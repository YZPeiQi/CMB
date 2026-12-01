"""课堂留言板应用入口。运行：python app.py。"""
import argparse
import hmac
import secrets
import sqlite3
import time
from functools import wraps
from pathlib import Path
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_db, init_db, close_db
import config
import security
ROOT=Path(__file__).resolve().parent

def create_app(settings=None):
    app=Flask(__name__,instance_path=str(ROOT/'instance'))
    app.config.from_object(config)
    app.config.update(DATABASE=str(ROOT/'instance'/'message_board.sqlite3'))
    if settings: app.config.update(settings)
    if not app.config.get('SECRET_KEY'):
        keyfile=ROOT/'instance'/'secret.key'
        keyfile.parent.mkdir(exist_ok=True)
        try:
            with keyfile.open('x',encoding='ascii') as f: f.write(secrets.token_hex(32))
        except FileExistsError: pass
        app.config['SECRET_KEY']=keyfile.read_text(encoding='ascii').strip()
    init_db(app)
    app.teardown_appcontext(close_db)
    def csrf_token():
        if 'csrf_token' not in session: session['csrf_token']=secrets.token_urlsafe(32)
        return session['csrf_token']
    @app.context_processor
    def template_values():
        return dict(csrf_token=csrf_token,project_name=app.config['PROJECT_NAME'])
    @app.template_filter('localtime')
    def localtime(value): return time.strftime('%Y-%m-%d %H:%M',time.localtime(value))
    @app.before_request
    def prepare_request():
        g.user=None
        rejected=security.inspect_request()
        if rejected is not None: return rejected
        if request.endpoint=='static': return None
        if request.method not in ('GET','HEAD','OPTIONS'):
            expected=session.get('csrf_token','')
            actual=request.form.get('csrf_token','') or request.headers.get('X-CSRF-Token','')
            if not expected or not isinstance(actual,str) or not hmac.compare_digest(expected,actual):
                return render_template('error.html',title='请求未通过验证',detail='表单已过期或缺少验证令牌，请重新打开页面后提交。'),403
        rejected=security.load_user()
        if rejected is not None: return rejected
        if g.user is not None and security.password_expired(g.user):
            if request.endpoint not in ('change_password','logout'):
                if request.method in ('GET','HEAD'):
                    flash('口令已使用满 90 天，请先修改口令。','warning')
                    return redirect(url_for('change_password'))
                return render_template('error.html',title='需要修改口令',detail='口令已过期，修改后才能继续使用留言板。'),403
    @app.after_request
    def response_headers(response):
        response.headers['Cache-Control']='no-store'
        return security.response_headers(response)
    def login_required(view):
        @wraps(view)
        def wrapper(*args,**kwargs):
            if g.user is None:
                flash('请先登录。','warning')
                return redirect(url_for('login'))
            return view(*args,**kwargs)
        return wrapper
    @app.get('/')
    def index(): return redirect(url_for('board' if g.user else 'login'))
    @app.route('/register',methods=['GET','POST'])
    def register():
        if request.method=='POST':
            username=request.form.get('username','').strip().casefold()
            password=request.form.get('password','')
            problem=None
            if not 2<=len(username)<=24 or not all(c.isalnum() or c in '_-.' for c in username):
                problem='用户名需为 2–24 个字母、数字、汉字、下划线、短横线或点。'
            elif password!=request.form.get('confirm',''): problem='两次输入的口令不一致。'
            else: problem=security.password_problem(password)
            if problem:
                flash(problem,'error')
                return render_template('register.html'),400
            now=time.time(); db=get_db()
            try:
                db.execute('INSERT INTO users(username,password_hash,password_changed_at,created_at) VALUES(?,?,?,?)',
                           (username,generate_password_hash(password),now,now))
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback(); flash('用户名已存在，请换一个用户名。','error')
                return render_template('register.html'),409
            flash('注册成功，请登录。','success')
            return redirect(url_for('login'))
        return render_template('register.html')
    @app.route('/login',methods=['GET','POST'])
    def login():
        if request.method=='POST':
            user,problem=security.authenticate(request.form.get('username','').strip().casefold(),request.form.get('password',''))
            if problem:
                flash(problem,'error')
                return render_template('login.html'),400
            security.start_session(user['id'])
            if security.password_expired(user):
                flash('口令已使用满 90 天，请先修改口令。','warning')
                return redirect(url_for('change_password'))
            flash('登录成功，欢迎回来。','success')
            return redirect(url_for('board'))
        return render_template('login.html')
    @app.post('/logout')
    @login_required
    def logout():
        security.end_session(); flash('已退出登录。','success')
        return redirect(url_for('login'))
    @app.route('/board',methods=['GET','POST'])
    @login_required
    def board():
        if request.method=='POST':
            content=request.form.get('content','').strip()
            if not 1<=len(content)<=1000:
                flash('留言需为 1–1000 个字符。','error')
                return redirect(url_for('board'))
            db=get_db()
            db.execute('INSERT INTO messages(user_id,content,created_at) VALUES(?,?,?)',(g.user['id'],content,time.time()))
            db.commit(); flash('留言已发布。','success')
            return redirect(url_for('board'))
        messages=get_db().execute('SELECT m.*,u.username FROM messages m JOIN users u ON u.id=m.user_id ORDER BY m.id DESC LIMIT 100').fetchall()
        count=get_db().execute('SELECT count(*) FROM messages').fetchone()[0]
        return render_template('board.html',messages=messages,count=count)
    @app.post('/messages/<int:message_id>/delete')
    @login_required
    def delete_message(message_id):
        db=get_db(); message=db.execute('SELECT * FROM messages WHERE id=?',(message_id,)).fetchone()
        if message is None: abort(404)
        if message['user_id']!=g.user['id']: abort(403)
        db.execute('DELETE FROM messages WHERE id=? AND user_id=?',(message_id,g.user['id']))
        db.commit(); flash('留言已删除。','success')
        return redirect(url_for('board'))
    @app.route('/change-password',methods=['GET','POST'])
    @login_required
    def change_password():
        if request.method=='POST':
            password=request.form.get('password','')
            if not check_password_hash(g.user['password_hash'],request.form.get('current_password','')):
                problem='当前口令不正确。'
            elif password!=request.form.get('confirm',''): problem='两次输入的新口令不一致。'
            elif check_password_hash(g.user['password_hash'],password): problem='新口令不能与当前口令相同。'
            else: problem=security.password_problem(password)
            if problem:
                flash(problem,'error'); return render_template('change_password.html'),400
            db=get_db()
            db.execute('UPDATE users SET password_hash=?,password_changed_at=?,failed_attempts=0,locked_until=0 WHERE id=?',
                       (generate_password_hash(password),time.time(),g.user['id']))
            db.commit(); security.revoke_user_sessions(g.user['id']); session.clear()
            flash('口令已更新，请使用新口令重新登录。','success')
            return redirect(url_for('login'))
        return render_template('change_password.html')
    @app.errorhandler(403)
    def forbidden(error): return render_template('error.html',title='无法执行此操作',detail='你只能删除自己发布的留言。'),403
    @app.errorhandler(404)
    def missing(error): return render_template('error.html',title='页面不存在',detail='这个地址或这条留言不存在。'),404
    @app.errorhandler(413)
    def too_large(error): return render_template('error.html',title='请求过大',detail='单次请求不能超过 64 KB。'),413
    return app
if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='课堂留言板')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=config.PORT)
    args = parser.parse_args()
    app = create_app()
    print(f'{config.PROJECT_NAME}：http://127.0.0.1:{args.port}', flush=True)
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
