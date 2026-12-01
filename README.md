# NetEntSec 校园网自动重连

适用于 **NetEntSec (安恒)** 校园网认证系统的断线自动重连脚本。

- 认证服务器: `114.114.114.114:90`
- 认证账号: `oj2` / `123456`
- 纯 Python 标准库实现，无需额外依赖

## 功能

- 🔍 周期性检测外网连通性（默认 30s）
- 🔄 断线后自动重新认证（最多重试 3 次）
- 💓 登录后定时心跳保活
- 📝 完整日志记录
- 🖥️ 支持 Windows / Linux
- ⚙️ 支持 PM2 进程管理

## 快速使用

```bash
# 前台运行
python3 netentsec_autologin.py

# 后台运行
python3 netentsec_autologin.py -d

# 单次登录
python3 netentsec_autologin.py --once

# 检测状态
python3 netentsec_autologin.py --test

# 登出
python3 netentsec_autologin.py --logout

# 详细日志
python3 netentsec_autologin.py -v
```

## PM2 管理 (Linux)

```bash
# 安装 PM2
npm install -g pm2

# 启动
pm2 start ecosystem.config.js
pm2 save

# 开机自启
pm2 startup systemd
pm2 save

# 常用命令
pm2 status                          # 查看状态
pm2 logs netentsec-autologin        # 实时日志
pm2 restart netentsec-autologin     # 重启
pm2 stop netentsec-autologin        # 停止
```

## 认证协议

NetEntSec 自定义协议：

| 接口 | 说明 |
|------|------|
| `POST /login` | 登录 |
| `POST /login` (login_type=heartbeat) | 心跳保活 |
| `POST /login` (login_type=logout) | 登出 |

密码使用自定义 `md6()` 加密（从 `crypt.js` 复现）：

```python
md6(password)  # 不是标准 MD6，是 NetEntSec 自定义算法
```

## 配置

脚本顶部可修改：

```python
AUTH_IP = '114.114.114.114'
AUTH_PORT = 90
USERNAME = 'oj2'
PASSWORD = '123456'
CHECK_URL = 'http://www.baidu.com'   # 连通性检测 URL
CHECK_INTERVAL = 30                   # 检测间隔 (秒)
LOGIN_RETRY = 3                       # 登录重试次数
```

## 文件

| 文件 | 说明 |
|------|------|
| `netentsec_autologin.py` | 主脚本 |
| `ecosystem.config.js` | PM2 配置 |
| `.gitignore` | Git 忽略规则 |
