#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 NODE_LINK 节点链接转成 sing-box 配置，供 Serv00/CT8 自动登录脚本使用。

用法（GitHub Actions 中由 workflow 调用）:
    NODE_LINK="vless://..." python setup_proxy.py

也可以直接传参（方便本地测试）:
    python setup_proxy.py "vless://..."

支持的协议: vless / vmess / trojan / hysteria2 / anytls
输出: 当前目录下的 sing-box-config.json（mixed 入站监听 127.0.0.1:1080）
未设置 NODE_LINK 时不生成配置，直接退出 0，登录脚本走直连。
"""

import base64
import json
import os
import sys
from urllib.parse import unquote, urlparse, parse_qs


def _first(query, key, default=None):
    v = query.get(key)
    return v[0] if v else default


def build_tls(query, host, force=False):
    """根据链接参数构造 sing-box 的 tls 对象；不需要 TLS 时返回 None。"""
    security = _first(query, 'security')
    sni = _first(query, 'sni') or host
    fp = _first(query, 'fp')
    alpn = _first(query, 'alpn')
    insecure = _first(query, 'insecure') in ('1', 'true')

    if security == 'reality':
        tls = {
            'enabled': True,
            'server_name': sni,
            'utls': {'enabled': True, 'fingerprint': fp or 'chrome'},
            'reality': {
                'enabled': True,
                'public_key': _first(query, 'pbk') or '',
                'short_id': _first(query, 'sid') or '',
            },
        }
    elif security == 'tls' or (security is None and force):
        tls = {
            'enabled': True,
            'server_name': sni,
            'utls': {'enabled': True, 'fingerprint': fp or 'chrome'},
        }
    else:
        return None

    if alpn:
        tls['alpn'] = [a.strip() for a in alpn.split(',') if a.strip()]
    if insecure:
        tls['insecure'] = True
    return tls


def build_transport(net, path=None, host=None, service_name=None):
    """根据传输类型构造 sing-box 的 transport 对象；tcp 直连时返回 None。"""
    net = (net or 'tcp').lower()
    if net == 'tcp':
        return None
    if net == 'ws':
        t = {'type': 'ws', 'path': unquote(path or '/')}
        if host:
            t['headers'] = {'Host': host}
        return t
    if net == 'grpc':
        return {'type': 'grpc', 'service_name': service_name or ''}
    if net in ('httpupgrade', 'http'):
        t = {'type': 'httpupgrade', 'path': unquote(path or '/')}
        if host:
            t['host'] = host
        return t
    return None


def parse_vless(u, query):
    out = {
        'type': 'vless',
        'server': u.hostname,
        'server_port': u.port or 443,
        'uuid': unquote(u.username or ''),
    }
    flow = _first(query, 'flow')
    if flow:
        out['flow'] = flow
    tls = build_tls(query, u.hostname)
    if tls:
        out['tls'] = tls
    tr = build_transport(_first(query, 'type'),
                         path=_first(query, 'path'),
                         host=_first(query, 'host'),
                         service_name=_first(query, 'serviceName'))
    if tr:
        out['transport'] = tr
    return out


def parse_vmess(u):
    # vmess://<base64(json)>，payload 可能分布在 netloc + path 上
    b64 = (u.netloc + u.path).strip()
    b64 += '=' * (-len(b64) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(b64).decode('utf-8'))
    except Exception as e:
        raise ValueError(f'vmess 链接 base64/JSON 解析失败: {e}')
    server = data.get('add') or ''
    out = {
        'type': 'vmess',
        'server': server,
        'server_port': int(data.get('port') or 443),
        'uuid': data.get('id') or '',
        'alter_id': int(data.get('aid') or data.get('alterId') or 0),
        'security': data.get('scy') or 'auto',
    }
    if str(data.get('tls') or '').lower() == 'tls':
        q = {'security': ['tls']}
        if data.get('sni'):
            q['sni'] = [data['sni']]
        if data.get('fp'):
            q['fp'] = [data['fp']]
        if data.get('alpn'):
            q['alpn'] = [data['alpn']]
        tls = build_tls(q, server, force=True)
        if tls:
            out['tls'] = tls
    tr = build_transport(data.get('net'),
                         path=data.get('path'),
                         host=data.get('host'),
                         service_name=data.get('serviceName'))
    if tr:
        out['transport'] = tr
    return out


def parse_trojan(u, query):
    out = {
        'type': 'trojan',
        'server': u.hostname,
        'server_port': u.port or 443,
        'password': unquote(u.username or ''),
    }
    tls = build_tls(query, u.hostname, force=True)
    if tls:
        out['tls'] = tls
    tr = build_transport(_first(query, 'type'),
                         path=_first(query, 'path'),
                         host=_first(query, 'host'),
                         service_name=_first(query, 'serviceName'))
    if tr:
        out['transport'] = tr
    return out


def parse_hysteria2(u, query):
    # hysteria2://password@host:port 或 hysteria2://user:password@host:port
    password = unquote(u.password) if u.password else unquote(u.username or '')
    out = {
        'type': 'hysteria2',
        'server': u.hostname,
        'server_port': u.port or 443,
        'password': password,
    }
    tls = build_tls(query, u.hostname, force=True)
    if tls:
        out['tls'] = tls
    obfs = _first(query, 'obfs')
    if obfs:
        out['obfs'] = {
            'type': obfs,
            'password': _first(query, 'obfs-password') or '',
        }
    return out


def parse_anytls(u, query):
    password = unquote(u.password) if u.password else unquote(u.username or '')
    out = {
        'type': 'anytls',
        'server': u.hostname,
        'server_port': u.port or 443,
        'password': password,
    }
    tls = build_tls(query, u.hostname, force=True)
    if tls:
        out['tls'] = tls
    return out


def parse_node_link(link):
    link = (link or '').strip()
    if not link:
        raise ValueError('NODE_LINK 为空')
    u = urlparse(link)
    scheme = (u.scheme or '').lower()
    query = parse_qs(u.query)
    if scheme == 'vless':
        return parse_vless(u, query)
    if scheme == 'vmess':
        return parse_vmess(u)
    if scheme == 'trojan':
        return parse_trojan(u, query)
    if scheme in ('hysteria2', 'hy2'):
        return parse_hysteria2(u, query)
    if scheme == 'anytls':
        return parse_anytls(u, query)
    raise ValueError(f'不支持的协议: {scheme}（支持 vless / vmess / trojan / hysteria2 / anytls）')


def main():
    link = sys.argv[1] if len(sys.argv) > 1 else os.environ.get('NODE_LINK', '')
    if not (link or '').strip():
        print('未设置 NODE_LINK，跳过代理配置，登录脚本将直连')
        return 0
    try:
        outbound = parse_node_link(link)
    except ValueError as e:
        print(f'❌ NODE_LINK 解析失败: {e}', file=sys.stderr)
        return 1
    if not outbound.get('server') or not outbound.get('server_port'):
        print('❌ NODE_LINK 缺少服务器地址或端口', file=sys.stderr)
        return 1

    config = {
        'log': {'level': 'info', 'timestamp': True},
        'inbounds': [
            {
                'type': 'mixed',
                'tag': 'mixed-in',
                'listen': '127.0.0.1',
                'listen_port': 1080,
            },
        ],
        'outbounds': [
            dict(outbound, tag='proxy'),
            {'type': 'direct', 'tag': 'direct'},
        ],
        'route': {'final': 'proxy'},
    }
    with open('sing-box-config.json', 'w', encoding='utf-8') as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    # 只打印非敏感信息，不输出 uuid / 密码等
    print(f"✅ 节点已解析: {outbound['type']}://{outbound['server']}:{outbound['server_port']} "
          f"(TLS: {'开' if outbound.get('tls') else '关'}, "
          f"传输: {outbound.get('transport', {}).get('type', 'tcp')})")
    print('✅ sing-box 配置已写入 sing-box-config.json（本地代理 127.0.0.1:1080）')
    return 0


if __name__ == '__main__':
    sys.exit(main())
