# Agent 安全控制平台产品设计稿 v0.1

## 1. 产品概述

### 产品名称

Agent Runtime Shield

### 一句话定位

为 AI Agent、MCP Server 和 AI 编程工具提供资产发现、威胁建模、DLP、运行时阻断和可审计证据。

### 目标用户

| 用户 | 主要任务 | 主要痛点 |
|---|---|---|
| 安全负责人 | 评估 Agent 风险并制定组织策略 | 不知道 Agent 能访问什么数据和工具 |
| 平台工程师 | 接入 Agent、MCP 和企业系统 | 每个框架的安全接入方式不同 |
| 开发负责人 | 在开发流程中修复风险 | 扫描结果难以转化为代码或配置修改 |
| 合规和审计人员 | 准备客户审计与合规材料 | 缺少可复核的调用和策略证据 |
| MSSP | 管理多个客户环境 | 缺少统一的租户、策略和告警视图 |

## 2. 产品目标

平台需要让用户在一个工作台中完成以下任务：

1. 发现组织内的 Agent、MCP Server、Skill、工具、身份和数据源。
2. 按 MAESTRO、MITRE ATLAS 和 OWASP Agentic Top 10 生成威胁分析。
3. 为数据、工具和接收方附加敏感度与使用范围。
4. 在工具调用前执行策略，支持允许、脱敏、阻断和人工审批。
5. 输出攻击路径、DLP 路径、修复建议和可审计证据。

## 3. 产品范围

### 第一版支持范围

- Claude Code、Cursor、Codex CLI 的基础接入
- MCP Server 发现和调用审计
- 本地文件、Git 仓库和环境变量扫描
- Secret、PII 和客户数据识别
- 工具调用前策略判断
- 数据脱敏、阻断和人工审批
- GitHub Actions
- JSON、SARIF、Markdown 报告

### 第一版暂不覆盖

- 全量模型安全评估
- 自研大规模越狱数据集
- 全行业合规模板
- 自动修改云端 IAM
- 浏览器端所有操作的完整录制

## 4. 产品架构

```mermaid
flowchart LR
    A[资产发现] --> B[数据分类与溯源]
    B --> C[威胁建模]
    C --> D[策略中心]
    D --> E[运行时执行]
    E --> F[审计与报告]

    G[本地 CLI] --> E
    H[MCP Gateway] --> E
    I[SDK Middleware] --> E
    J[GitHub Actions] --> C
    K[Agent Logs] --> F
```

### 模块职责

| 模块 | 职责 |
|---|---|
| 资产发现 | 发现 Agent、MCP、工具、Skill、模型、身份和数据源 |
| 数据分类与溯源 | 识别 PII、Secret、源代码、客户数据和内部数据 |
| 威胁建模 | 建立信任边界、攻击路径和框架映射 |
| 策略中心 | 管理 Agent、任务、工具、数据和接收方策略 |
| 运行时执行 | 在调用前和结果返回后执行允许、脱敏、阻断和审批 |
| 审计与报告 | 记录决策、生成报告、支持重放和修复验证 |

## 5. 信息架构

```text
工作台
├── 总览
├── Agent 资产
│   ├── Agent 列表
│   ├── MCP Server
│   ├── Tools
│   ├── Skills
│   ├── Models
│   └── Identities
├── 数据安全
│   ├── 数据资产
│   ├── 分类标签
│   ├── 数据流
│   ├── 记忆与向量库
│   └── 外部接收方
├── 威胁建模
│   ├── 系统模型
│   ├── 攻击路径
│   ├── MAESTRO 映射
│   ├── MITRE ATLAS 映射
│   └── OWASP 映射
├── 策略中心
│   ├── 工具策略
│   ├── DLP 策略
│   ├── 身份策略
│   ├── 审批规则
│   └── 策略版本
├── 事件中心
│   ├── 实时事件
│   ├── 阻断事件
│   ├── 数据外发
│   └── 调用重放
└── 报告中心
    ├── 风险报告
    ├── DLP 报告
    ├── 修复报告
    └── 审计证据包
```

## 6. 核心页面设计

### 6.1 总览页

#### 页面目标

让安全负责人在一分钟内了解当前风险、数据外发和待处理事项。

#### 低保真布局

```text
┌─────────────────────────────────────────────────────────────┐
│ Agent 安全控制平台                    环境：生产 ▼  用户头像 │
├──────────────┬──────────────────────────────────────────────┤
│ 风险概览     │ Agent 数量  24    高风险 Agent  3             │
│              │ MCP Server 61    数据外发事件  17             │
│              ├──────────────────────────────────────────────┤
│              │ 高风险攻击路径                                  │
│              │ 1. support-agent → public-model → customer_data │
│              │ 2. release-bot → shell.exec → production        │
│              ├──────────────────────────────────────────────┤
│              │ 待处理事项                                      │
│              │ 5 个待审批策略    3 个高风险工具变更            │
└──────────────┴──────────────────────────────────────────────┘
```

#### 核心组件

- 风险总数
- 高风险 Agent
- 未授权工具
- 敏感数据外发
- 近 24 小时阻断事件
- 待审批策略
- 高风险攻击路径

### 6.2 Agent 详情页

#### 页面目标

展示 Agent 的身份、工具、数据、策略、风险和最近调用。

#### 页面结构

```text
Agent 名称：support-agent                         风险等级：高

基本信息 | 工具权限 | 数据访问 | 调用记录 | 威胁模型 | 策略

身份
  Agent ID       support-agent
  所属团队       Customer Support
  当前凭证       短期凭证，剩余 18 分钟

可调用工具
  search_customer       允许
  create_ticket         允许
  send_email            需审批
  shell.exec            阻断

数据访问
  customer.name         脱敏
  customer.phone        脱敏
  customer.address      阻断进入公共模型
  order.status          允许

当前风险
  可从外部工单内容触发 customer 数据查询
  工具结果缺少数据接收方限制
```

### 6.3 威胁建模页

#### 页面目标

把系统结构、攻击路径、DLP 风险和修复动作放在同一个视图。

```mermaid
flowchart LR
    U[外部工单] --> A[support-agent]
    A --> T[search_customer]
    T --> D[customer database]
    A --> M[public model]
    M --> O[外部工单回复]

    classDef risk fill:#fee2e2,stroke:#dc2626,color:#7f1d1d;
    class M,O risk;
```

#### 右侧风险面板

```text
风险 R-014
标题：客户数据可能进入公共模型
严重程度：严重
来源：customer database
触发入口：外部工单内容
攻击类型：间接提示注入、数据外泄
DLP 命中：CustomerData、PII
当前策略：无模型接收方限制
建议动作：
  1. customer.address 进入公共模型前阻断
  2. customer.phone 执行掩码
  3. search_customer 限制为当前工单关联客户
  4. 禁止写入长期记忆
状态：待处理
```

### 6.4 策略中心

#### 策略编辑器

```yaml
apiVersion: agent.security/v1
kind: Policy
metadata:
  name: support-agent-dlp
spec:
  agent: support-agent
  task: order-support
  allow:
    - tool: search_customer
      resource: current_ticket.customer
    - tool: create_ticket
  transform:
    - data: customer.phone
      action: mask
    - data: customer.address
      action: remove
  deny:
    - data: credential
      destination: public_model
    - data: customer_data
      action: memory.write
  approval:
    - tool: send_email
    - tool: refund_order
      environment: production
```

#### 策略版本功能

- 草稿
- 观察模式
- 模拟执行
- 审批发布
- 回滚
- 变更差异
- 受影响 Agent
- 受影响数据流

### 6.5 事件重放页

#### 页面目标

让安全人员重建一次调用，理解策略为什么允许或阻断。

```text
时间线
09:31:04  用户提交工单
09:31:05  Agent 读取工单内容
09:31:05  Agent 请求 search_customer
09:31:05  发现 customer.phone
09:31:05  执行脱敏策略
09:31:06  Agent 请求 public_model
09:31:06  阻断 customer.address
09:31:06  生成脱敏回复

决策依据
  数据分类：CustomerData、PII
  接收方：public_model
  策略：support-agent-dlp v3
  决策：部分允许，部分脱敏，部分阻断
```

## 7. 核心用户流程

### 流程一，首次接入

```text
安装 CLI
→ 扫描本机 Agent 和 MCP 配置
→ 发现 Agent、工具和数据源
→ 生成初始威胁模型
→ 进入观察模式
→ 收集真实调用轨迹
→ 自动生成策略草案
→ 管理员审批
→ 进入阻断模式
```

### 流程二，处理高风险事件

```text
检测到敏感数据外发
→ 判断 Agent、任务、接收方和策略
→ 执行脱敏或阻断
→ 创建风险事件
→ 映射 MAESTRO、ATLAS 和 OWASP
→ 生成修复建议
→ 验证修复后的攻击路径
→ 关闭风险
```

## 8. 风险评分

风险评分应同时考虑安全影响和 Agent 自主性：

```text
风险分数 =
数据敏感度
× 接收方暴露程度
× 工具权限
× Agent 自主性
× 攻击可达性
× 现有控制缺口
```

建议显示以下因素，避免只给出一个不可解释的分数：

- 数据类型
- 数据量
- 是否跨租户
- 是否进入公共模型
- 是否涉及生产环境
- 是否需要人工审批
- 是否存在长期凭证
- 是否存在可复现攻击路径

## 9. 第一版技术设计

### 事件模型

```json
{
  "event_id": "evt_001",
  "timestamp": "2026-12-19T09:31:05Z",
  "actor": "user_123",
  "agent_id": "support-agent",
  "task_id": "ticket_7788",
  "tool": "search_customer",
  "action": "read",
  "source": "crm.customer",
  "data_labels": ["CustomerData", "PII"],
  "destination": "public_model",
  "decision": "redact",
  "policy": "support-agent-dlp-v3",
  "evidence": ["trace_001", "classification_093"]
}
```

### 第一版技术栈建议

| 能力 | 选择 |
|---|---|
| 策略引擎 | Open Policy Agent 或 Cerbos |
| PII 检测 | Microsoft Presidio |
| Secret 检测 | TruffleHog、Gitleaks |
| 事件采集 | OpenTelemetry |
| 本地代理 | Go 或 Rust |
| 控制台 | React、TypeScript |
| 数据库 | PostgreSQL |
| 本地模式 | SQLite |
| 报告格式 | JSON、SARIF、Markdown、PDF |

## 10. MVP 验收标准

第一版完成后，用户应能够：

- 在 5 分钟内扫描本机 Agent 和 MCP 配置。
- 看到 Agent、工具、身份和数据源清单。
- 识别 Secret、PII 和客户数据。
- 模拟一次提示注入导致的数据外发。
- 阻断指定字段进入公共模型。
- 对手机号、邮箱和地址执行脱敏。
- 对高风险工具触发人工审批。
- 查看一次完整调用的决策依据。
- 生成一份包含威胁映射和 DLP 结果的报告。
- 通过 GitHub Actions 阻止高风险配置合并。

## 11. 成功指标

### 开发者使用指标

- CLI 首次运行完成率
- GitHub Action 接入数量
- 每个项目的重复扫描次数
- 规则误报反馈数量
- 开源 Issue 和贡献数量

### 产品价值指标

- 发现的高风险数据流数量
- 阻断的真实外发事件数量
- 策略草案被采纳的比例
- 从观察模式进入阻断模式的时间
- 修复后风险路径减少比例
- 审计证据生成时间

## 12. 第一版产品决策

第一版优先支持 AI 编程代理和 MCP，因为这类场景的工具边界、文件边界和 Secret 风险比较清晰，开发者可以直接安装和验证。客服 Agent、企业 RAG 和多 Agent 编排可以在事件模型稳定后接入。

平台的核心结果应从“发现一个风险”扩展到“指出数据从哪里来、由哪个 Agent 处理、经过哪个工具、发往哪个接收方、哪条策略阻断了路径，以及修复后风险是否消失”。

