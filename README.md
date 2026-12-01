# 巧乐签 · 雨课堂助手

一个自托管的雨课堂辅助工具。用自己的雨课堂账号登录，自动处理课堂签到、查看课程与课件，附带一套卡密准入机制和运营后台。

前端是单文件 H5（无框架无构建），后端是 FastAPI + SQLite，整体打包成单个 Docker 容器，内存占用约 40MB。

> 本项目用于技术学习与研究，基于对雨课堂公开 Web 接口的协议分析实现。

---

## 特性

| 模块 | 说明 |
|---|---|
| 扫码登录 | 内置雨课堂四区域（普通版 / 荷塘 / 长江 / 黄河），服务端代理扫码，会话不落前端 |
| 自动签到 | 后台任务轮询课堂状态，检测到进行中的课堂即自动签到 |
| 课程与课件 | 课程列表、当前课堂、课件同步、课件内容 |
| 随堂题 | 题目与选项、提交答案（`dt` 参数模拟思考耗时） |
| 卡密准入 | 一次性卡密核销，绑定设备 + 有效期，未核销不能登录 |
| 运营后台 | `/admin` 批量生成卡密、核销统计、用户列表、操作日志 |
| 多用户隔离 | 每用户独立会话，sessionid 加密落盘，出站请求统一限流 |

---

## 架构

```
浏览器 (单文件 H5)
    │  X-Token(本站会话)  X-Device(设备指纹)
    ▼
FastAPI 后端
    ├── 会话层      users 表：token → 雨课堂 sessionid(加密) + 区域
    ├── 准入层      licenses 表：device_id → 有效期，未核销则 403
    ├── 卡密层      codes 表：一次性核销（原子 UPDATE ... WHERE used=0）
    ├── 自动签到    asyncio 后台任务，按 token 隔离
    └── 上游客户端  Cookie: sessionid + xtbz 等必需头
            │
            ▼
        雨课堂官方 API  /api/v3/**  /v2/api/web/**
```

### 目录

```
.
├── app/
│   ├── main.py           FastAPI 应用与全部路由
│   ├── upstream.py       雨课堂客户端、扫码登录、二维码解码
│   ├── db.py             SQLite 数据层（WAL）
│   ├── crypto.py         敏感字段加密（Fernet）
│   ├── static/
│   │   ├── app.html      用户端 H5（单文件，零依赖）
│   │   └── admin.html    管理后台
│   ├── requirements.txt
│   └── Dockerfile
├── docs/
│   └── 技术方案.md        协议分析、接口清单、实现细节
├── docker-compose.yml
└── .env.example
```

---

## 快速开始

### 1. 准备环境变量

```bash
cp .env.example .env
# 编辑 .env，至少设置 YKT_ADMIN_PASSWORD
```

| 变量 | 必填 | 说明 |
|---|---|---|
| `YKT_ADMIN_PASSWORD` | ✅ | 管理后台密码，不设置则后台禁止登录 |
| `YKT_SECRET` | 否 | sessionid 加密密钥（Fernet base64）。留空则自动生成到 `/data/.secret` |
| `YKT_MAX_OUTBOUND` | 否 | 出站并发上限，默认 8 |
| `YKT_SESSION_TTL_DAYS` | 否 | 会话保留天数，默认 30 |
| `YKT_DB` | 否 | 数据库路径，默认 `/data/ykt.db` |

### 2. 启动

```bash
docker compose up -d --build
```

容器只监听 `127.0.0.1:8801`，需要自行用 Nginx/Caddy 反代出去。

### 3. 反代示例（Nginx）

```nginx
server {
    listen 443 ssl http2;
    server_name ykt.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    client_max_body_size 16m;

    location / {
        proxy_pass http://127.0.0.1:8801;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
    }
}
```

### 4. 使用

1. 打开 `https://ykt.example.com/admin`，用 `YKT_ADMIN_PASSWORD` 登录
2. 生成一批卡密（可选套餐/天数/数量）
3. 打开 `https://ykt.example.com/app`，输入卡密解锁
4. 扫码或粘贴 sessionid 登录雨课堂
5. 开启自动签到

---

## 卡密准入机制

卡密不是"付费墙"，而是**登录前的准入凭证**。

```
打开 /app
  └─ GET /api/license/check  (X-Device)
       ├─ 未激活 → 兑换码页 → POST /api/license/verify
       │                          ├─ 码不存在 / 已被用 → 拒绝
       │                          └─ 核销成功 → 绑定设备 + 写入有效期
       └─ 已激活 → 登录页
```

关键设计：

- **一次性**：`UPDATE codes SET used=1 WHERE code=? AND used=0`，两人同抢只有一个成功
- **绑设备不绑账号**：同一设备退出再登录不用重输，换设备要新码
- **有效期**：按卡密天数计算，到期后重新拦回兑换码页
- **后端强制**：`/api/login` 与 `/api/login/qr` 都会校验，直接调接口同样被 403

---

## 雨课堂接口要点

以下均来自真实抓包与实测（详见 `docs/技术方案.md`）。

### 认证

```
Cookie: sessionid=<32 位 hex>
```

**注意**：扫码返回的 `Auth` 是 UUID 格式，**不能**直接当 cookie 用。正确链路是：

```
GET  /api/v3/user/login/app-web-pre-info   → qrContent + token(JWT, 300s)
     （服务端把 qrContent 编码成二维码图片给前端）
用户用雨课堂 App 扫码
POST /api/v3/user/login/app-web-login {token}  → 长轮询
     → 响应头 Set-Cookie 里下发真正的 sessionid
```

### 必需请求头

```
xtbz: ykt
Xt-Agent: web
X-Client: web
uv-id: 0
university-id: 0
Referer: https://www.yuketang.cn/v2/web/index
```

### 常用接口

| 用途 | 接口 |
|---|---|
| 用户信息 | `GET /api/v3/user/basic-info` |
| 课程列表 | `GET /v2/api/web/courses/list?identity=2` |
| 进行中课堂 | `GET /api/v3/classroom/on-lesson` |
| 课堂日志 | `GET /v2/api/web/logs/learn/<classroom_id>?actype=-1&page=0&offset=20&sort=-1` |
| 签到 | `POST /api/v3/lesson/checkin` `{"source":14,"lessonId":"<字符串>"}` |
| 课件 | `GET /api/v3/lesson/presentation/fetch?presentationId=xxx` |
| 题目 | `GET /api/v3/lesson/problem/choice-detail?presentationId=xxx` |
| 答题 | `POST /api/v3/lesson/problem/answer` |

### 错误码

| code | 含义 | 处理 |
|---|---|---|
| `50000` | UNAUTHENTICATED 会话失效 | 停止重试，引导重新扫码 |
| `50004` | LESSON_END | 动态二维码缺 `inviteCode`，或课堂真的结束了 |
| `50016` | CLASSROOM_NOT_FOUND | 换下一个 |
| `50019` | 未绑定学校身份 | 提示用户绑定 |
| `50070` | 课堂已结束 | 停止该课堂轮询 |
| `50100` | 签到已结束 / 重复 | 幂等处理 |
| `50400` | BAD_REQUEST 缺参数 | 检查请求体 |

### 两种签到，参数完全不同

雨课堂前端源码：

```js
checkin: function checkin() {
    var code = arguments[1];
    var params = { 'source': +source };
    if (code) {
        params['inviteCode'] = code;        // 动态二维码：带凭证
        params['joinIfNotIn'] = true;       // 注意：此时不传 lessonId
    } else {
        params['lessonId'] = this.lessonID; // 普通签到
    }
}
```

| 模式 | 请求体 | 需要扫码吗 |
|---|---|---|
| 普通签到 | `{source, lessonId}` | 不需要，`lessonId` 从 `/api/v3/classroom/on-lesson` 取 |
| 动态二维码 | `{source, inviteCode, joinIfNotIn: true}` | **需要** `inviteCode` |

`inviteCode` 来自扫码后打开的 URL：

```
https://www.yuketang.cn/lesson/fullscreen/v3/<lessonID>?source=14&code=<inviteCode>
```

前端在 `init()` 里 `if (query && query.code) this.inviteCode = query.code;` 取出它。

**不带 `inviteCode` 时会返回 `50004 LESSON_END`** —— 这个错误码有误导性，课其实还在进行中，
只是服务端按「动态二维码模式缺凭证」处理了。前端遇到 50004 会跳转 `/v/index/lessonend`，
所以用户看到的是"课程已结束"。

因此本项目的 `/api/sign/scan` 与 `/api/sign/qr-image` 两个接口负责这一模式：
前者接收二维码链接或纯文本，后者接收截图自动解码，最终都用
`{source, inviteCode, joinIfNotIn: true}` 提交。

---

## 安全设计

| 项 | 做法 |
|---|---|
| 敏感字段 | `sessionid` 用 Fernet（AES-128-CBC + HMAC）加密后落盘，密钥在 `/data/.secret`（权限 600） |
| 扫码票据 | ticket 绑定创建它的设备，跨设备查询返回 403 |
| 管理后台 | PBKDF2 哈希比对 + 恒定时间比较 + 10 分钟 8 次失败限流 |
| 出站限流 | 全局 Semaphore 限制并发，自动签到间隔下限 30 秒 |
| 会话隔离 | 每个请求按 `X-Token` 取用户，各自独立 client，不共享连接 |
| 单点登录 | 同一雨课堂账号只保留一条会话，旧 token 自动失效 |

> `/data/.secret` 一定要备份。丢失后所有已存的 `sessionid` 都无法解密，用户需要重新扫码。

---

## 技术文档

[`docs/技术方案.md`](docs/技术方案.md) 包含：

- 目标站的完整工作原理还原
- 925 个接口的全量地图与命名空间
- 扫码登录长轮询 → 短轮询状态机的改造思路
- 实测报文、错误码字典、请求模板
- 自建方案：数据表 DDL、核心代码骨架、部署配置、风险对策

---

## License

MIT
