# 课堂留言板

基于 Python、Flask 和 SQLite 的 Web 项目，支持账号注册、登录、退出、修改口令、
发布留言、查看留言和删除自己的留言。页面适配电脑与手机浏览器。

## 项目结构

```text
课堂留言板/
├── app.py                  # 应用入口与业务路由
├── config.py               # 端口、口令和会话配置
├── db.py                   # 数据库连接与初始化
├── schema.sql              # 数据库表结构
├── security.py             # 认证、会话、请求检查与日志
├── requirements.txt        # Python 依赖
├── templates/              # Jinja 页面模板
├── static/style.css        # 页面样式
├── tests/test_system.py    # 集成测试
├── docs/                   # 技术说明与验证记录
└── instance/               # 首次运行时自动生成，不包含在源码包中
```

## 环境与运行

需要 Python 3.10 或以上。在项目根目录打开终端：

```powershell
python -m pip install -r requirements.txt
python app.py
```

浏览器访问 http://127.0.0.1:5000 。首次使用时点击“注册”创建自己的账号。
项目没有预置账号，不依赖旧工程目录或外部数据库服务。按 Ctrl+C 停止服务。

建议使用虚拟环境隔离依赖：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

修改端口：`python app.py --port 5001`。
同一局域网访问：`python app.py --host 0.0.0.0 --port 5000`，
其他设备使用运行电脑的局域网 IPv4 地址访问，并确保网络与防火墙允许连接。

## 使用规则

- 用户名为 2–24 个字符，不区分大小写；数据库具有唯一约束。
- 口令为 8–128 位，包含大小写字母、数字和特殊符号。
- 口令使用满 90 天后需修改，修改成功后重新登录。
- 连续登录失败 5 次锁定 10 分钟，锁定状态保存到数据库。
- 会话超过 15 分钟没有请求，再次访问时返回 401 并提示重新登录。
- 退出或修改口令会撤销对应服务端会话，旧凭证无法继续使用。
- 留言为 1–1000 个字符，显示最近 100 条；用户只能删除自己的留言。

## 数据与配置

首次运行自动创建 `instance/message_board.sqlite3` 和 `instance/secret.key`。
安全事件写入 `instance/security.jsonl`，日志中的口令和认证 Cookie 内容脱敏。
备份时保留数据库；迁移现有会话还需要保留密钥。不要提交运行数据或密钥到 Git。

`config.py` 集中配置默认端口、锁定次数及时间、口令有效期和会话超时。
本项目使用 SQLite，无需安装 MySQL。Flask 自带服务用于本机开发运行；
如部署 HTTPS，应配置对应的 Web 服务并将 `SESSION_COOKIE_SECURE` 设为 True。

## 测试

```powershell
python -m unittest discover -s tests -v
```

测试使用临时数据库，不修改日常账号和留言。时间相关测试使用受控时间戳，
不需要等待 90 天或 15 分钟。技术实现见 `docs/技术说明.md`。
