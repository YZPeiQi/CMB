"""真实路由与 SQLite 集成自检；临时数据库，不改动 instance 数据。"""
import json
from contextlib import closing
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from werkzeug.security import generate_password_hash
from app import create_app
import config

PASSWORD='Classroom!2026'
PASSWORD_HASH=generate_password_hash(PASSWORD)

class CommonTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.options=dict(TESTING=True,SECRET_KEY='test-only-secret',DATABASE=str(Path(self.tmp.name)/'test.sqlite3'),
                          ATTACK_LOG=str(Path(self.tmp.name)/'attacks.jsonl'))
        self.app=create_app(self.options); self.client=self.app.test_client()
        self.sql('INSERT INTO users(username,password_hash,password_changed_at,created_at) VALUES(?,?,?,?)',
                 ('student',PASSWORD_HASH,time.time(),time.time()))
    def tearDown(self): self.tmp.cleanup()
    def sql(self,query,args=()):
        with closing(sqlite3.connect(self.options['DATABASE'])) as db:
            result=db.execute(query,args)
            rows=result.fetchall()
            db.commit()
            return rows
    def token(self,client=None):
        client=client or self.client
        client.get('/login')
        with client.session_transaction() as session: return session['csrf_token']
    def post(self,path,data,client=None,follow=False):
        client=client or self.client
        values=dict(data); values['csrf_token']=self.token(client)
        return client.post(path,data=values,follow_redirects=follow)
    def login(self,client=None,password=PASSWORD):
        return self.post('/login',dict(username='student',password=password),client)
    def test_pages_and_styles(self):
        for path in ['/login','/register','/static/style.css']:
            with self.client.get(path) as response:
                self.assertEqual(response.status_code,200,path)
        self.assertEqual(self.client.get('/not-found').status_code,404)
    def test_login_and_logout(self):
        self.assertEqual(self.client.get('/board').status_code,302)
        self.assertEqual(self.login().status_code,302)
        self.assertEqual(self.client.get('/board').status_code,200)
        self.assertEqual(self.post('/logout',{}).status_code,302)
        self.assertEqual(self.client.get('/board').status_code,302)
    def test_registration_duplicate_and_case(self):
        self.assertEqual(self.post('/register',dict(username='newuser',password=PASSWORD,confirm=PASSWORD)).status_code,302)
        self.assertEqual(self.post('/register',dict(username='NEWUSER',password=PASSWORD,confirm=PASSWORD)).status_code,409)
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql('INSERT INTO users(username,password_hash,password_changed_at,created_at) VALUES(?,?,?,?)',
                     ('newuser',PASSWORD_HASH,time.time(),time.time()))
    def test_publish_persist_and_delete(self):
        self.login()
        self.assertEqual(self.post('/board',dict(content='你好，课堂！')).status_code,302)
        page=self.client.get('/board').get_data(as_text=True)
        self.assertIn('你好，课堂！',page)
        rows=self.sql('SELECT id,content FROM messages')
        self.assertEqual(rows[0][1],'你好，课堂！')
        self.assertEqual(self.post(f'/messages/{rows[0][0]}/delete',{}).status_code,302)
        self.assertEqual(self.sql('SELECT count(*) FROM messages')[0][0],0)
    def test_other_users_cannot_delete(self):
        self.login(); self.post('/board',dict(content='不可越权删除'))
        message_id=self.sql('SELECT id FROM messages')[0][0]
        self.post('/logout',{})
        self.post('/register',dict(username='otheruser',password=PASSWORD,confirm=PASSWORD))
        self.post('/login',dict(username='otheruser',password=PASSWORD))
        self.assertEqual(self.post(f'/messages/{message_id}/delete',{}).status_code,403)
        self.assertEqual(self.sql('SELECT count(*) FROM messages')[0][0],1)
    def test_csrf_and_size_limit(self):
        self.assertEqual(self.client.post('/login',data={'username':'student','password':PASSWORD}).status_code,403)
        self.assertEqual(self.client.post('/login',data='A'*70000,content_type='text/plain').status_code,413)
    def test_change_password(self):
        self.login()
        self.assertEqual(self.post('/change-password',dict(current_password=PASSWORD,password='NewPass!2026',confirm='NewPass!2026')).status_code,302)
        self.assertEqual(self.login(password=PASSWORD).status_code,400)
        self.assertEqual(self.login(password='NewPass!2026').status_code,302)
    def test_output_escape_independent_of_input_filter(self):
        text='<svg onload=alert(1)> & <script>alert(1)</script>'
        self.sql('INSERT INTO messages(user_id,content,created_at) VALUES(1,?,?)',(text,time.time()))
        self.login(); page=self.client.get('/board').get_data(as_text=True)
        self.assertIn('&lt;svg onload=alert(1)&gt;',page)
        self.assertNotIn('<svg onload=alert(1)>',page)
        self.assertEqual(self.sql('SELECT content FROM messages')[0][0],text)

class AuthenticationTests(CommonTests):
    # 复用 setUp 和工具，不重复执行公共测试。
    def test_password_complexity(self):
        for password in ['12345678','abcdefgh','Abcdefg1','abcdef1!','ABCDEFG1!','Aa1!']:
            with self.subTest(password=password):
                self.assertEqual(self.post('/register',dict(username='weaktest',password=password,confirm=password)).status_code,400)
        self.assertEqual(self.post('/register',dict(username='strongtest',password=PASSWORD,confirm=PASSWORD)).status_code,302)
    def test_expired_password_forces_change(self):
        self.sql('UPDATE users SET password_changed_at=?',(time.time()-91*86400,))
        result=self.login(); self.assertTrue(result.location.endswith('/change-password'))
        self.assertEqual(self.client.get('/change-password').status_code,200)
        self.assertTrue(self.client.get('/board').location.endswith('/change-password'))
        with self.client.session_transaction() as state: token=state['csrf_token']
        self.assertEqual(self.client.post('/board',data={'csrf_token':token,'content':'不能越过改密'}).status_code,403)
        self.assertEqual(self.post('/change-password',dict(current_password=PASSWORD,password='Changed!2026',confirm='Changed!2026')).status_code,302)
        self.assertTrue(self.login(password='Changed!2026').location.endswith('/board'))
    def test_lock_at_five_and_survive_restart(self):
        for _ in range(5): self.assertEqual(self.login(password='Wrong!2026').status_code,400)
        failures,locked=self.sql('SELECT failed_attempts,locked_until FROM users')[0]
        self.assertEqual(failures,5); self.assertGreater(locked,time.time()+590)
        other=create_app(self.options).test_client()
        self.assertIn('锁定',self.login(other).get_data(as_text=True))
    def test_unlock_after_deadline(self):
        self.sql('UPDATE users SET failed_attempts=5,locked_until=?',(time.time()-1,))
        self.assertEqual(self.login().status_code,302)
        self.assertEqual(self.sql('SELECT failed_attempts,locked_until FROM users')[0],(0,0.0))
    def test_failures_reset_after_success(self):
        self.login(password='Wrong!2026'); self.login()
        self.assertEqual(self.sql('SELECT failed_attempts FROM users')[0][0],0)
    def test_logout_replay_returns_401(self):
        self.login(); self.client.get('/board')
        old=self.client.get_cookie(config.SESSION_COOKIE_NAME).value
        self.post('/logout',{})
        replay=self.app.test_client(); replay.set_cookie(config.SESSION_COOKIE_NAME,old)
        self.assertEqual(replay.get('/board').status_code,401)
    def test_idle_timeout_and_replay(self):
        self.login(); self.client.get('/board')
        old=self.client.get_cookie(config.SESSION_COOKIE_NAME).value
        self.sql('UPDATE auth_sessions SET last_seen=?',(time.time()-901,))
        self.assertEqual(self.client.get('/board').status_code,401)
        replay=self.app.test_client(); replay.set_cookie(config.SESSION_COOKIE_NAME,old)
        self.assertEqual(replay.get('/board').status_code,401)
    def test_password_change_revokes_other_sessions(self):
        self.login(); other=self.app.test_client(); self.login(other)
        old=other.get_cookie(config.SESSION_COOKIE_NAME).value
        self.post('/change-password',dict(current_password=PASSWORD,password='Changed!2026',confirm='Changed!2026'))
        other.set_cookie(config.SESSION_COOKIE_NAME,old)
        self.assertEqual(other.get('/board').status_code,401)
    def test_sql_query_form_json_cookie(self):
        payload="' OR '1'='1"
        self.assertEqual(self.client.get('/login',query_string={'username':payload}).status_code,403)
        self.assertEqual(self.client.post('/login',data={'username':payload}).status_code,403)
        self.assertEqual(self.client.post('/board',json={'nested':[{'content':payload}]}).status_code,403)
        cookie_client=self.app.test_client(); cookie_client.set_cookie('test_payload',payload)
        self.assertEqual(cookie_client.get('/login').status_code,403)
        records=[json.loads(line) for line in Path(self.options['ATTACK_LOG']).read_text(encoding='utf-8').splitlines()]
        self.assertEqual(len(records),4)
        self.assertTrue(all(row['rule']=='SQL_INJECTION' for row in records))
        self.assertEqual(records[-1]['sample'],'[redacted]')
    def test_xss_and_encoded_variants(self):
        for payload in ['<script>alert(1)</script>','<svg onload=alert(1)>','&lt;script&gt;alert(1)&lt;/script&gt;','%3Cscript%3Ealert(1)%3C/script%3E']:
            with self.subTest(payload=payload):
                self.assertEqual(self.client.post('/board',data={'content':payload}).status_code,403)
        self.assertEqual(self.sql('SELECT count(*) FROM messages')[0][0],0)
    def test_all_methods_static_and_header(self):
        for method in ['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD']:
            with self.subTest(method=method):
                self.assertEqual(self.client.open('/board',method=method,query_string={'q':"' OR '1'='1"}).status_code,403)
        self.assertEqual(self.client.get('/static/style.css',query_string={'q':'<script>x</script>'}).status_code,403)
        self.assertEqual(self.client.get('/login',headers={'X-Test-Payload':'<script>x</script>'}).status_code,403)
    def test_password_redaction_and_normal_text(self):
        self.client.post('/login',data={'password':'<script>Secret!2026</script>'})
        log=Path(self.options['ATTACK_LOG']).read_text(encoding='utf-8')
        self.assertNotIn('Secret!2026',log); self.assertIn('[redacted]',log)
        self.login(); self.assertEqual(self.post('/board',dict(content="O'Reilly，今天学习 SQL 和 XSS。")).status_code,302)
    def test_browser_accept_and_comment_obfuscation(self):
        headers={'Accept':'text/html,application/xhtml+xml,image/webp,*/*;q=0.8'}
        self.assertEqual(self.client.get('/login',headers=headers).status_code,200)
        with self.client.get('/static/style.css',headers={'Accept':'text/css,*/*;q=0.1'}) as response:
            self.assertEqual(response.status_code,200)
        self.assertEqual(self.client.get('/login',query_string={'q':"'/**/OR/**/'1'='1"}).status_code,403)
    def test_security_headers_and_cookie(self):
        result=self.client.get('/login')
        self.assertIn("script-src 'none'",result.headers['Content-Security-Policy'])
        self.assertIn('HttpOnly',result.headers.get('Set-Cookie',''))
        self.assertIn('SameSite=Lax',result.headers.get('Set-Cookie',''))
        self.assertEqual(config.LOCK_SECONDS,600); self.assertEqual(config.SESSION_IDLE_SECONDS,900)
    def test_exact_expiry_boundary(self):
        from unittest.mock import patch
        import security
        with self.app.app_context(), patch('security.time.time',return_value=10000000):
            self.assertTrue(security.password_expired({'password_changed_at':10000000-90*86400}))
            self.assertFalse(security.password_expired({'password_changed_at':10000000-90*86400+1}))
# 防止继承公共 test 方法造成重复计数。
for name in list(CommonTests.__dict__):
    if name.startswith('test_'): setattr(AuthenticationTests,name,None)

if __name__ == '__main__':
    unittest.main(verbosity=2)
