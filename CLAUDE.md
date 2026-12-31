# CLAUDE.md - payloadgate 工程开发与安全架构规范

## 1. 工作区位置与架构铁律
- **项目路径**：`D:\starship\Crypto\payloadgate`（独立于 `Aerospace\tlegate` 与 `Crypto\reth`，绝对零耦合）。
- **核心产品定位**：**100% 离线（Air-Gapped）、零私钥接触、确定性智能合约部署字节码剖析与交易载荷安检引擎（CLI + MCP Server）**。
- **产品展示重心（重要）**：
  - **前台展示核心（Deployment & Verification Gate）**：面向合约开发者与安全审计，重点突出**合约部署字节码（Initcode）剖析**——自动剥离并解码构造函数参数（解决区块浏览器源码验证痛点）、解析末尾 CBOR 编译器版本（`solc`）与 IPFS 指纹、静态扫描高危操作码。CLI 人类可读输出（`rich`）必须将该部分作为核心体检看板优先展示。
  - **后台稳固基石（Interaction & Address Gate）**：离线解码 EVM Calldata、EIP-712 结构化签名风控拦截与多链地址校验作为底层确定性引擎，保持极简、稳定、零崩溃。

### 绝对工程红线（Hard Constraints）
1. **绝对零网络请求（Air-Gapped First）**：严禁任何 HTTP/RPC/WebSocket 请求。所有计算通过本地数学与字节流操作完成。
2. **绝对零私钥接触**：严禁引入私钥导入、助记词派生或签名发送功能。
3. **许可证安全红线**：仅允许引入 **MIT / BSD / Apache-2.0** 宽松协议依赖（如 `typer`、`pydantic`、`rich`、`mcp`、`eth-abi`、`eth-utils`、`cbor2`）。**严禁引入 GPL / AGPL 传染性库**（严禁引入 `slither`）。
4. **Git 提交规范**：提交 commit 时保持干净，不要在 commit message 中添加额外署名尾巴。

---

## 2. 标准目录结构约定

```text
payloadgate/
├── CLAUDE.md                        # 本工程规范
├── pyproject.toml                   # Apache-2.0 打包配置 (CLI: payloadgate, MCP: payloadgate-mcp)
├── README.md                        # 对外文档（首屏突出字节码验证与构造参数提取，次屏介绍底层交易安检）
├── src/
│   └── payloadgate/
│       ├── __init__.py
│       ├── models.py                # Pydantic 强类型输出模型 (BytecodeReport, DecodeResult, RiskFlag)
│       ├── bytecode_inspector.py    # 【核心展示层】部署字节码分析：构造参数剥离 + CBOR 元数据 + Opcode 扫描
│       ├── abi_registry.py          # 【后台基石】内置离线标准 4-byte 选择器字典
│       ├── decoder.py               # 【后台基石】EVM Calldata 离线解码与字节偏移异常翻译
│       ├── address_validator.py     # 【后台基石】多链地址数学校验 (EVM EIP-55, BTC Base58/Bech32, SOL Base58)
│       ├── typed_data_auditor.py    # 【后台基石】EIP-712 结构化签名与 Permit 风险剖析
│       ├── risk_engine.py           # 统一确定性安全规则引擎
│       ├── cli.py                   # Typer + Rich 命令行入口 (严格 0 / 1 / 2 Fail-Closed 退出码)
│       └── mcp_server.py            # 标准 stdio MCP Server (全部标注 readOnlyHint=True)
└── tests/
    ├── fixtures/                    # 真实部署字节码（含 CBOR 尾缀与末尾拼接构造参数）、Calldata 与 EIP-712 样本
    ├── test_bytecode_inspector.py
    ├── test_decoder.py
    ├── test_address_validator.py
    ├── test_risk_engine.py
    └── test_cli_and_mcp.py
```

---

## 3. Fail-Closed 确定性退出码规范
- **Exit Code `0` (`SAFE`)**：格式合法、解析成功，且未触发任何中高危风险规则。
- **Exit Code `1` (`RISK_FLAGGED`)**：解析成功，但命中安全风控规则（如 `BYTECODE_SELFDESTRUCT`、`UNLIMITED_APPROVAL`、`setApprovalForAll(true)`、`PERMIT_HIGH_RISK`、`ZERO_ADDRESS_TARGET`、`UNKNOWN_SELECTOR` 等）。
- **Exit Code `2` (`DECODE_OR_FORMAT_ERROR`)**：输入非法（非法 Hex 字符、ABI 长度截断、校验和错误、非法 JSON）。

---

## 4. 核心模块实现要求

### 4.1 `pyproject.toml` 生成要求（首批生成）
- 参照同级项目 `Aerospace\tlegate\pyproject.toml` 的现代 `setuptools` 风格：
  - `name = "payloadgate"`, `version = "0.1.0"`, `license = { text = "Apache-2.0" }`, `requires-python = ">=3.10"`。
  - 核心依赖：`typer>=0.9.0`, `pydantic>=2.0.0`, `rich>=13.0.0`, `mcp>=1.0.0`, `eth-abi>=5.0.0`, `eth-utils>=4.0.0`, `cbor2>=5.6.0`。
  - 开发依赖 (`dev`)：`pytest>=7.0.0`, `ruff>=0.1.0`, `mypy>=1.0.0`。
  - 脚本入口：`payloadgate = "payloadgate.cli:app"`，`payloadgate-mcp = "payloadgate.mcp_server:main"`。

### 4.2 `bytecode_inspector.py`（核心展示引擎）
1. **CBOR 编译器指纹提取**：读取字节码最后 2 字节大端序整数 `meta_len`，向前截取 `meta_len` 字节并用 `cbor2.loads()` 解码，提取 `solc` 编译器版本号（3 字节主/次/修订号格式化为 `x.y.z`）与 `ipfs` / `bzzr0` / `bzzr1` 哈希（Hex 展示）。无有效 CBOR 时安全标记 `has_cbor_metadata=False`，严禁崩溃。
2. **构造函数参数剥离与解码**：
   - 支持模式 A（传入 `creation_bytecode` 前缀剥离）与模式 B（无纯字节码时，利用末尾 CBOR 元数据结束位置自动定位构造参数起始偏移量）。
   - 提取 `encoded_constructor_args` 原始 Hex（方便用户直接复制粘贴到 Etherscan 验证页面），若同时提供 `abi_json`，自动查找 `"type": "constructor"` 条目并用 `eth_abi.decode` 还原为可读参数列表。
3. **指令流级 Opcode 扫描**：遍历字节码时遇到 `0x60`~`0x7f`（`PUSH1`~`PUSH32`）必须跳过对应的 `1`~`32` 字节立即数，精准检出 `0xff` (`SELFDESTRUCT`)、`0xf4` (`DELEGATECALL`)、`0xf0`/`0xf5` (`CREATE`/`CREATE2`)。

### 4.3 `cli.py` 与 `mcp_server.py`
- **CLI 核心命令**（把 `inspect-bytecode` 放在首位展示）：
  1. `payloadgate inspect-bytecode <hex_data> [--abi <path>] [--creation-bytecode <hex>] [--json]`
  2. `payloadgate decode <hex_data> [--abi <path>] [--json]`
  3. `payloadgate check-address <address> [--chain auto|evm|btc|sol] [--json]`
  4. `payloadgate inspect-typed-data <json_path> [--json]`
  5. `payloadgate mcp`（启动 stdio MCP 服务）
- **MCP Tools**（全部声明 `ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)`）：
  - `inspect_bytecode`、`decode_calldata`、`validate_address`、`audit_typed_data`。

---

## 5. 首批执行指令（Step 1）
请首先生成 `pyproject.toml` 与 `src/payloadgate/models.py`、`src/payloadgate/bytecode_inspector.py` 骨架，暂停等待人工审核 `pyproject.toml` 依赖后再继续推进后续模块。
