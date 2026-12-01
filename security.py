"""身份鉴别、持久会话、请求检测和安全日志。"""
import hashlib
import html
import json
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from flask import current_app, g, render_template, request, session
from werkzeug.security import check_password_hash
from db import get_db

# 请求模式检测用于识别典型恶意输入；实际 SQL 使用参数化，HTML 输出继续转义。
SQL_PATTERN=re.compile(
    r"(?:['\"]\s*(?:or|and)\b\s*['\"\d(])|(?:\bunion\s+(?:all\s+)?select\b)|"
    r"(?:;\s*(?:drop|delete|update|insert|alter)\b)|(?:\b(?:sleep|benchmark)\s*\()|"
    r"(?:\bor\s+\d+\s*=\s*\d+)",re.I)
XSS_PATTERN=re.compile(r'<\s*(?:script|iframe|object|embed)\b|javascript\s*:|<[^>]+\bon[a-z]+\s*=|<[^>]+\bsrcdoc\s*=',re.I)

def password_problem(password):
    if not 8<=len(password)<=128:
        return '口令需为 8–128 位，并包含大小写字母、数字和特殊符号。'
    if not (re.search(r'[A-Z]',password) and re.search(r'[a-z]',password) and re.search(r'[0-9]',password)
            and any(not c.isalnum() and not c.isspace() for c in password)):
        return '口令必须同时包含大写字母、小写字母、数字和特殊符号。'
    return None

def password_expired(user):
    return time.time()-user['password_changed_at']>=current_app.config['PASSWORD_MAX_AGE_SECONDS']

def walk_values(value,prefix):
    if isinstance(value,dict):
        for key,item in value.items():
            yield prefix+'.key',str(key)
            yield from walk_values(item,prefix+'.'+str(key))
    elif isinstance(value,list):
        for index,item in enumerate(value): yield from walk_values(item,f'{prefix}[{index}]')
    elif value is not None: yield prefix,str(value)

def log_attack(rule,channel,value):
    path=Path(current_app.config['ATTACK_LOG']); path.parent.mkdir(parents=True,exist_ok=True)
    sensitive=any(word in channel.lower() for word in ('password','confirm','cookie','authorization'))
    record=dict(time=datetime.now(timezone.utc).isoformat(),rule=rule,remote_addr=request.remote_addr,
                method=request.method,path=request.path[:160],channel=channel[:160],
                sample='[redacted]' if sensitive else value[:160])
    # JSON 转义换行；禁止记录口令、认证 Cookie 等原始秘密。
    with path.open('a',encoding='utf-8') as handle:
        handle.write(json.dumps(record,ensure_ascii=False)+'\n')

def inspect_request():
    # 对所有方法生效；覆盖路径、查询、表单、JSON、Cookie、请求头、文本正文。
    values=[('path',request.path)]
    for source,fields in [('query',request.args),('form',request.form)]:
        for key in fields:
            values.append((source+'.key',key))
            values.extend((source+'.'+key,value) for value in fields.getlist(key))
    if request.is_json: values.extend(walk_values(request.get_json(silent=True),'json'))
    for key,value in request.cookies.items():
        values.extend([('cookie.key',key),('cookie.'+key,value)])
    for key,value in request.headers.items(): values.append(('header.'+key,value))
    if request.mimetype not in ('application/x-www-form-urlencoded','multipart/form-data') and not request.is_json:
        raw=request.get_data(cache=True,as_text=True)
        if raw: values.append(('body',raw))
    for channel,raw in values:
        normalized=raw
        for _ in range(3):
            decoded=html.unescape(unquote(normalized))
            if decoded==normalized: break
            normalized=decoded
        # MIME 通配符 */* 是正常浏览器请求头；不能按独立注释片段误拦。
        sql_value=re.sub(r'/\*.*?\*/',' ',normalized,flags=re.S)
        rule='SQL_INJECTION' if SQL_PATTERN.search(sql_value) else 'XSS' if XSS_PATTERN.search(normalized) else None
        if rule:
            log_attack(rule,channel,raw)
            return render_template('error.html',title='请求已拦截',detail='检测到疑似恶意输入，本次请求已拒绝并记录日志。'),403
    return None

def token_digest(token): return hashlib.sha256(token.encode('utf-8')).hexdigest()

def session_rejected(detail):
    session.clear()
    return render_template('error.html',title='登录状态已失效',detail=detail),401

def load_user():
    token=session.get('auth_token')
    if not token: return None
    db=get_db(); digest=token_digest(token)
    row=db.execute('SELECT user_id,last_seen FROM auth_sessions WHERE digest=?',(digest,)).fetchone()
    if row is None: return session_rejected('旧登录凭证已撤销，请重新登录。')
    now=time.time()
    if now-row['last_seen']>=current_app.config['SESSION_IDLE_SECONDS']:
        db.execute('DELETE FROM auth_sessions WHERE digest=?',(digest,)); db.commit()
        return session_rejected('会话无操作超时，请重新登录。')
    g.user=db.execute('SELECT * FROM users WHERE id=?',(row['user_id'],)).fetchone()
    if g.user is None:
        db.execute('DELETE FROM auth_sessions WHERE digest=?',(digest,)); db.commit()
        return session_rejected('账号不存在，请重新登录。')
    db.execute('UPDATE auth_sessions SET last_seen=? WHERE digest=?',(now,digest)); db.commit()
    return None

def authenticate(username,password):
    db=get_db()
    # 写事务保证并发失败计数不丢失，锁定状态保存在 SQLite 中。
    db.execute('BEGIN IMMEDIATE')
    try:
        user=db.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone(); now=time.time()
        if user is None:
            db.commit(); return None,'用户名或口令不正确。'
        if user['locked_until']>now:
            remaining=max(1,int(user['locked_until']-now+0.999)); db.commit()
            return None,f'账号已锁定，请在 {remaining} 秒后重试。'
        if not check_password_hash(user['password_hash'],password):
            failures=(0 if user['locked_until'] else user['failed_attempts'])+1
            locked_until=now+current_app.config['LOCK_SECONDS'] if failures>=current_app.config['MAX_FAILURES'] else 0
            db.execute('UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?',(failures,locked_until,user['id']))
            db.commit()
            if locked_until: return None,f'连续 {failures} 次登录失败，账号已锁定 {current_app.config["LOCK_SECONDS"]} 秒。'
            return None,f'用户名或口令不正确。（连续失败 {failures} 次）'
        db.execute('UPDATE users SET failed_attempts=0,locked_until=0 WHERE id=?',(user['id'],)); db.commit()
        return user,None
    except Exception:
        db.rollback(); raise

def start_session(user_id):
    end_session(); token=secrets.token_urlsafe(32); session['auth_token']=token
    db=get_db(); now=time.time()
    db.execute('DELETE FROM auth_sessions WHERE last_seen<=?',(now-current_app.config['SESSION_IDLE_SECONDS'],))
    db.execute('INSERT INTO auth_sessions(digest,user_id,last_seen) VALUES(?,?,?)',(token_digest(token),user_id,now)); db.commit()

def end_session():
    token=session.get('auth_token')
    if token:
        db=get_db(); db.execute('DELETE FROM auth_sessions WHERE digest=?',(token_digest(token),)); db.commit()
    session.clear()

def revoke_user_sessions(user_id):
    db=get_db(); db.execute('DELETE FROM auth_sessions WHERE user_id=?',(user_id,)); db.commit()

def response_headers(response):
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='same-origin'
    response.headers['X-Frame-Options']='DENY'
    return response
