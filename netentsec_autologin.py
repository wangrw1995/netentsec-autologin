#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
校园网认证自动重连脚本
NetEntSec 认证系统 (114.114.114.114)

功能:
  - 周期性检测外网连通性
  - 断线后自动重新认证
  - 登录后定时心跳保活
  - 日志记录所有事件

用法:
  python3 netentsec_autologin.py           # 前台运行
  python3 netentsec_autologin.py -d        # 后台运行(Linux)
  python3 netentsec_autologin.py --once    # 只登录一次就退出
  python3 netentsec_autologin.py --test    # 测试连接并退出

纯标准库实现, 无需安装额外依赖.
"""

import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar
import http.client
import re
import time
import sys
import os
import signal
import argparse
import logging
import socket
import platform
import json
import datetime

# ============ 配置 ============
AUTH_IP = '114.114.114.114'
AUTH_PORT = 90
USERNAME = 'oj2'
PASSWORD = '123456'

# 检测配置
CHECK_URL = 'http://www.baidu.com'    # 用什么 URL 检测外网
CHECK_INTERVAL = 30                    # 检测间隔 (秒)
CHECK_TIMEOUT = 5                      # 检测超时 (秒)
CHECK_FAIL_THRESHOLD = 2               # 连续失败几次才判定为断线

# 登录配置
LOGIN_URL = f'http://{AUTH_IP}:{AUTH_PORT}/login'
HEARTBEAT_URL = LOGIN_URL
LOGOUT_URL = LOGIN_URL
LOGIN_RETRY = 3                        # 登录最大重试次数
LOGIN_RETRY_INTERVAL = 5               # 登录重试间隔 (秒)

# 心跳
HEARTBEAT_INTERVAL = 60                 # 默认心跳间隔 (秒), 服务器返回 0 时用这个

# 日志
LOG_FILE = '/tmp/netentsec_autologin.log' if platform.system() == 'Linux' else \
    os.path.join(os.path.expanduser('~'), 'netentsec_autologin.log')

# ============ NetEntSec md6 加密 ============
def netentsec_md6(s):
    """NetEntSec 自定义密码加密 (从 crypt.js 复现)"""
    ret = ''
    c = 0xbb
    b = '0123456789ABCDEF'

    def mc(a_char):
        if a_char == 0x20:
            return '+'
        elif ((a_char < 0x30 and a_char not in [0x2d, 0x2e]) or
              (a_char < 0x41 and a_char > 0x39) or
              (a_char > 0x5a and a_char < 0x61 and a_char != 0x5f) or
              a_char > 0x7a):
            return '%' + b[a_char >> 4] + b[a_char & 15]
        else:
            return chr(a_char)

    def m(a):
        return (((a & 1) << 7) | ((a & 2) << 5) | ((a & 4) << 3) | ((a & 8) << 1) |
                ((a & 0x10) >> 1) | ((a & 0x20) >> 3) | ((a & 0x40) >> 5) | ((a & 0x80) >> 7))

    for i in range(len(s)):
        c = m(ord(s[i])) ^ (0x35 ^ (i & 0xff))
        ret += mc(c)
    return ret


# ============ HTTP 客户端 ============
class NetClient:
    def __init__(self):
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj)
        )
        self.agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'

    def get(self, url, timeout=10):
        req = urllib.request.Request(url)
        req.add_header('User-Agent', self.agent)
        req.add_header('Accept', '*/*')
        try:
            r = self.opener.open(req, timeout=timeout)
            return r.read().decode('utf-8', errors='replace'), r.geturl(), r.status
        except Exception as e:
            return '', url, 0

    def post(self, url, data, timeout=10):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode('utf-8')
        req = urllib.request.Request(url, data=data)
        req.add_header('User-Agent', self.agent)
        req.add_header('Content-Type', 'application/x-www-form-urlencoded')
        req.add_header('Accept', '*/*')
        try:
            r = self.opener.open(req, timeout=timeout)
            return r.read().decode('utf-8', errors='replace'), r.geturl(), r.status
        except Exception as e:
            return '', url, 0


# ============ 核心认证逻辑 ============
class NetEntSecAuth:
    def __init__(self, username, password):
        self.username = username
        self.password = password
        self.md6_password = netentsec_md6(password)
        self.client = NetClient()
        self.logged_in = False
        self.last_login_time = None
        self.heartbeat_interval = HEARTBEAT_INTERVAL
        self.last_heartbeat = 0
        self.consecutive_failures = 0
        self.start_time = time.time()

    # --- 检测外网连通性 ---
    def check_internet(self):
        """
        检测外网是否通畅.
        返回: True=已连外网, False=需要认证
        """
        body, final_url, status = self.client.get(CHECK_URL, timeout=CHECK_TIMEOUT)
        if status == 0:
            # 完全网络不通
            return None  # 网络故障
        # 如果最终 URL 里包含认证服务器 IP, 说明被劫持了
        if AUTH_IP in final_url:
            return False
        # 如果页面里有认证相关的特征文字, 也说明没通过
        if '用户认证系统' in body or 'login_type' in body:
            return False
        return True

    # --- 登录 ---
    def login(self):
        """
        执行登录流程.
        返回: True=成功, False=失败
        """
        md6_pwd = netentsec_md6(self.password)
        login_data = {
            'login_type': 'login',
            'username': self.username,
            'password': md6_pwd,
            'password1': '',
            'page_language': 'zh',
        }

        for attempt in range(1, LOGIN_RETRY + 1):
            logger.info(f'登录尝试 #{attempt}/{LOGIN_RETRY}')

            body, final_url, status = self.client.post(LOGIN_URL, login_data)

            # 判断密码错误 (明确失败, 不需要重试)
            if '密码错误' in body or '用户名或密码' in body or '错误提示' in body:
                logger.error('密码错误, 登录失败 (不需要重试)')
                return False

            # 判断是否成功: 方式有几种
            success = False

            # 方式1: 跟随 JS 重定向, 检查页面内容
            if 'window.location' in body:
                m = re.search(r"document\.location[^=]*=\s*['\"]([^'\"]+)['\"]", body)
                if m:
                    redirect_url = m.group(1)
                    logger.debug(f'跟随重定向: {redirect_url}')
                    sbody, _, _ = self.client.get(redirect_url)
                    logger.debug(f'重定向后页面长度: {len(sbody)}')

                    if '成功' in sbody or '您已经' in sbody:
                        success = True
                    # 提取 NETENTSEC 信息
                    ns = re.search(r'_NETENTSEC\s*=\s*(\{[^}]+\})', sbody)
                    if ns:
                        try:
                            ns_info = json.loads(ns.group(1))
                            real_user = ns_info.get('USERNAME', '?')
                            login_time = ns_info.get('LOGINTIME', '?')
                            logger.info(f'服务器返回用户: {real_user}, 登录时间: {login_time}')
                            if real_user and real_user != '?':
                                success = True
                        except Exception:
                            pass

            # 方式2: POST 响应是 JS 重定向 (服务器接受了请求, 没报错)
            if not success and ('location.href' in body or 'window.location' in body):
                logger.debug('POST 返回重定向, 视为登录请求被接受')
                success = True

            # 方式3: 直接检查外网是否通了 (最可靠的验证)
            if not success:
                time.sleep(1)
                internet = self.check_internet()
                if internet is True:
                    logger.debug('外网已通, 确认登录成功')
                    success = True

            if success:
                self.logged_in = True
                self.last_login_time = time.time()
                self.heartbeat_interval = HEARTBEAT_INTERVAL
                self.consecutive_failures = 0
                logger.info(f'认证成功 ✓')
                return True
            else:
                logger.warning(f'登录返回: body={body[:200]}')
                if attempt < LOGIN_RETRY:
                    time.sleep(LOGIN_RETRY_INTERVAL)

        logger.error(f'登录失败 (已重试 {LOGIN_RETRY} 次)')
        return False

    # --- 心跳 ---
    def heartbeat(self):
        """发送心跳保活"""
        body, _, status = self.client.post(HEARTBEAT_URL, {'login_type': 'heartbeat'})
        if status == 200 and body.strip().isdigit():
            interval = int(body.strip())
            if interval > 0:
                self.heartbeat_interval = interval
            self.last_heartbeat = time.time()
            return True
        return False

    # --- 登出 ---
    def logout(self):
        self.client.post(LOGOUT_URL, {'login_type': 'logout'})
        self.logged_in = False
        logger.info('已登出')

    # --- 运行主循环 ---
    def run(self):
        logger.info('=' * 60)
        logger.info('NetEntSec 校园网自动重连脚本启动')
        logger.info(f'  认证服务器: {AUTH_IP}:{AUTH_PORT}')
        logger.info(f'  账号: {USERNAME}')
        logger.info(f'  检测间隔: {CHECK_INTERVAL}s')
        logger.info(f'  日志文件: {LOG_FILE}')
        logger.info('=' * 60)

        # 先检测当前状态
        internet = self.check_internet()
        if internet is True:
            logger.info('启动检测: 外网已通, 无需登录')
            self.logged_in = True
            self.last_login_time = time.time()
        elif internet is False:
            logger.info('启动检测: 外网断了, 正在登录...')
            self.login()
        elif internet is None:
            logger.warning('启动检测: 网络完全不通, 等待恢复...')

        last_check = time.time()
        last_heartbeat_check = time.time() - self.heartbeat_interval  # 立即尝试一次心跳

        # 主循环
        while not stop_flag[0]:
            try:
                now = time.time()

                # 心跳 (每 heartbeat_interval 秒)
                if self.logged_in and (now - last_heartbeat_check) >= self.heartbeat_interval:
                    hb_ok = self.heartbeat()
                    last_heartbeat_check = now
                    if hb_ok:
                        logger.debug(f'心跳 OK (间隔 {self.heartbeat_interval}s)')
                    else:
                        logger.warning('心跳失败')
                        self.consecutive_failures += 1

                # 外网检测 (每 CHECK_INTERVAL 秒)
                if (now - last_check) >= CHECK_INTERVAL:
                    last_check = now
                    internet = self.check_internet()

                    if internet is True:
                        if not self.logged_in:
                            logger.info('外网恢复, 状态同步')
                        self.logged_in = True
                        self.consecutive_failures = 0
                    elif internet is False:
                        self.consecutive_failures += 1
                        logger.warning(f'检测到外网断开 ({self.consecutive_failures}/{CHECK_FAIL_THRESHOLD})')

                        if self.consecutive_failures >= CHECK_FAIL_THRESHOLD:
                            logger.info('确认断线, 开始自动重连...')
                            self.logged_in = False
                            time.sleep(2)
                            self.login()
                    elif internet is None:
                        logger.warning('网络完全不可达 (可能是物理网络问题)')

                # 短暂休眠
                time.sleep(1)

            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f'主循环异常: {e}', exc_info=True)
                time.sleep(5)

        logger.info('收到退出信号, 正在关闭...')
        logger.info('脚本已退出')


# ============ 日志初始化 ============
def setup_logging(verbose=False):
    global logger
    logger = logging.getLogger('netentsec')
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    # 文件 handler
    try:
        fh = logging.FileHandler(LOG_FILE, encoding='utf-8')
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            '%(asctime)s [%(levelname)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        ))
        logger.addHandler(fh)
    except Exception as e:
        print(f'无法创建日志文件 {LOG_FILE}: {e}')

    # 控制台 handler
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(logging.Formatter(
        '%(asctime)s [%(levelname)s] %(message)s',
        datefmt='%H:%M:%S'
    ))
    logger.addHandler(ch)


# ============ 信号处理 ============
stop_flag = [False]

def signal_handler(signum, frame):
    logger.info(f'收到信号 {signum}, 准备退出...')
    stop_flag[0] = True


# ============ 入口 ============
def main():
    parser = argparse.ArgumentParser(description='NetEntSec 校园网自动重连')
    parser.add_argument('-v', '--verbose', action='store_true', help='详细日志')
    parser.add_argument('-d', '--daemon', action='store_true', help='后台运行(Linux)')
    parser.add_argument('--once', action='store_true', help='只登录一次就退出')
    parser.add_argument('--test', action='store_true', help='测试连接状态')
    parser.add_argument('--logout', action='store_true', help='立即登出')
    args = parser.parse_args()

    setup_logging(verbose=args.verbose)

    # 注册信号
    signal.signal(signal.SIGINT, signal_handler)
    if platform.system() == 'Linux':
        signal.signal(signal.SIGTERM, signal_handler)

    auth = NetEntSecAuth(USERNAME, PASSWORD)

    if args.test:
        print('=== 连接测试 ===')
        st = auth.check_internet()
        if st is True:
            print('外网通畅 ✓')
        elif st is False:
            print('外网已断 (需认证)')
        else:
            print('网络完全不可达')
        return

    if args.logout:
        auth.logout()
        return

    if args.once:
        print('=== 单次登录 ===')
        auth.login()
        st = auth.check_internet()
        print(f'登录后外网状态: {"通畅" if st else "仍不通"}')
        return

    if args.daemon and platform.system() == 'Linux':
        # Fork 到后台
        try:
            pid = os.fork()
            if pid > 0:
                print(f'已启动后台进程 PID={pid}, 日志: {LOG_FILE}')
                sys.exit(0)
            os.setsid()
            os.umask(0)
            pid = os.fork()
            if pid > 0:
                sys.exit(0)
        except OSError as e:
            print(f'Fork 失败: {e}')
            sys.exit(1)
        # 关闭 stdin/stdout/stderr
        sys.stdin = open('/dev/null', 'r')
        sys.stdout = open('/dev/null', 'w')
        sys.stderr = open('/dev/null', 'w')

    auth.run()


if __name__ == '__main__':
    main()
