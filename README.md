# 自动化安全评估系统

一个面向源码的安全评估平台：接入代码工程 → 自动侦察 → 静态污点审计 → 沙箱内无害 PoC 验证 → 攻击链推演 → 生成结构化报告。内置两个练习靶场，开箱即可演示完整的 SQL 注入检测链路。

## 核心特性

- **五阶段流水线**：环境侦察 → 源码审计 → 动态验证 → 路径推演 → 报告生成，阶段状态与日志通过 SSE 实时推送到前端。
- **双 Agent 模式**：
  - `deterministic`（确定性）：纯规则流水线，无需外部依赖，零成本、可复现。
  - `deepagents`（默认）：主 planner + 5 个子 Agent。缺少依赖、没有模型 key 或运行期异常时自动回退到确定性模式。
- **Verified 判据来自证据**：漏洞只有命中沙箱探针响应中的预期特征才升级为 `Verified`；环境缺依赖时降级为 `StaticConfirmed` 并保持原严重度，不靠模型臆测改写验证状态。
- **虚拟运行时 PoC**：沙箱缺少第三方依赖时自动生成轻量桩；桩按"探针标记是否进入 SQL 语句文本"判定注入（拼接命中、参数化不误报），让缺少真实依赖的项目也能完成动态验证。
- **沙箱隔离**：云端 Docker 优先（无网络、内存/CPU/进程数限制），连接失败自动回退本地进程沙箱；源码只读挂载，探针写入临时会话目录。
- **多用户 + 密钥隔离**：PBKDF2 密码存储、签名 HttpOnly Cookie、任务按 owner 隔离；DeepSeek key 按人加密保存（主密钥来自环境变量），页面仅回显掩码。
- **多格式报告**：Markdown / HTML / 打印版 PDF（浏览器"另存为 PDF"）。

## 快速开始

### 1. 启动服务

```bash
python run.py
```

默认监听 `http://127.0.0.1:8765/`（端口可在 `config/app.json` 的 `server.port` 修改）。

### 2. 首次登录

首次启动时如果没有任何用户，系统会自动创建管理员账号 `admin`：

- 若设置了环境变量 `SEC_EVAL_ADMIN_PASSWORD`，用该密码登录；
- 否则随机生成初始密码，**只在首次启动的控制台打印一次**，请记下。

用户名同样可用环境变量 `SEC_EVAL_ADMIN_USER` 指定。之后可在页面"模型设置"里配置自己的 DeepSeek API key 和相关参数。

### 3. 跑一次评估

1. 登录后进入"项目概览"，点"新建评估项目"，选择内置靶场或自己的源码：

   ![项目概览与新建评估项目](docs/screenshots/01-projects.png)

2. 内置源码选 `vulnerable_shop`（SQL 注入 + 任意文件上传 → RCE）或 `user_center`（IDOR + 信息泄露）；不填 API key 会自动走确定性流水线，填了 key 则走 deepagents 模式。
3. 进入评估工作台观察五阶段推进，查看漏洞验证状态与攻击链：

   ![评估工作台：五阶段流水线与漏洞验证](docs/screenshots/02-workbench.png)

   上图为 `user_center` 靶场结果：平行越权访问（IDOR）与敏感信息泄露均判定为 `Verified`。若用 `vulnerable_shop`，SQL 注入的 PoC 证据中会含 `POC_SQLI_OK`。
4. 评估完成后到"报告中心"查看汇总，可导出 Markdown / HTML / 打印版 PDF：

   ![安全报告中心](docs/screenshots/03-report.png)

也可接入本地目录、源码压缩包或 Git 地址（Git 导入需要本机/network 可达）。

## 系统架构

```
接入层  app/ingress/        源码接入（内置/本地/zip/git）、技术栈与依赖识别
分析层  app/analysis/       AST 污点分析（source→sink）、补丁模板生成
沙箱层  app/sandbox_adapter/ Docker / 本地进程执行器与统一协议
Agent  app/agents/          五阶段确定性流水线 + deepagents 版（deep/）
状态层  app/core/           数据模型、持久化状态、鉴权、事件总线、配置
报告层  app/reporting/      Markdown / HTML / 打印版 PDF 报告
接口层  app/api/server.py   HTTP API + SSE 事件流 + 静态资源
前端    web/                Vue 3 全局构建（已本地化到 web/js/vendor/，零 npm 构建）
靶场    targets/            vulnerable_shop、user_center
底座    sandbox/            沙箱底层实现（按依赖顺序加载为 app.sandbox.*）
```

数据流：`detect()` 提取技术栈与依赖 → `AgentContext.tech_stack` → 审计产出漏洞 → PoC 在沙箱执行探针 → 依据响应判定状态 → 攻击链只用 `Verified` 节点 → 报告聚合事实。

## 验证状态说明

| 状态 | 含义 |
|---|---|
| `Verified` | 沙箱探针命中预期特征，具备动态实证 |
| `StaticConfirmed` | 静态污点链完整，但环境缺依赖无法实测，保持原严重度 |
| `Unverified` | 未命中特征且证据不足，严重度降级 |

攻击链推演只消费 `Verified` 节点，因此当环境无法实测时攻击链为空是预期行为，不代表漏洞不存在。

## 运行测试

```bash
python -m unittest discover -s tests -v
```

逐 Agent 单测位于 `tests/agents/`，共享夹具 `tests/agents/harness.py`（隔离全局状态、假沙箱、不写真实数据）：

```bash
python -m unittest tests.agents.test_recon_agent -v
```

端到端测试会跑完整内置靶场流水线（本地沙箱，无需 Docker）。

## 配置说明

`config/app.json` 主要项：

- `server.host/port`：监听地址。
- `sandbox.mode`：`docker`（默认优先）或 `local`；`fallback_to_local` 控制连接失败时是否回退本地进程。
- `sandbox.network_mode`、`memory_limit`、`nano_cpus`、`pids_limit`、`command_timeout_seconds`：沙箱资源与隔离约束。
- `llm.mode`：`deepagents` 或 `deterministic`；`base_url` / `model` 为模型接入点（默认 DeepSeek）；`guard` 限制递归与模型调用预算。
- `auth.session_ttl_seconds`：会话有效期。

密钥相关环境变量：`SEC_EVAL_MASTER_KEY`（加密用户 API key 的主密钥，建议部署时设置）、`SEC_EVAL_ADMIN_USER` / `SEC_EVAL_ADMIN_PASSWORD`（首次管理员账号）。

## 目录与数据

运行产生的数据位于 `data/`（会话、报告、状态），已加入 `.gitignore`，不会提交。`AutoSec-Agent/` 是工作区内的另一个独立项目，同样已排除。

## 说明

本项目定位为安全评估演示与研究，内置靶场为专门构造的脆弱代码。请在隔离环境中使用，勿对未授权的真实系统执行评估。
