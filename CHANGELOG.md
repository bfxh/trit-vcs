# Changelog

本文件遵循 Keep a Changelog；日期用 ISO 8601。
读数与口径记在这里，机器状态（盘符路径、临时目录）不记 —— `scripts/docs_hygiene.py` 会拦。

## [Unreleased]

### Changed
- MSRV 从 1.89 抬到 1.101：主库 2026-12-27 把 workspace `rust-version` 升到 1.101（当前 stable），
  本仓随之对齐。CI 的 MSRV job 与 `.github/required-checks.txt` 改成 `MSRV (1.101)`
  （`dtolnay/rust-toolchain@1.101.0`），`change_policy.json` 的 Cargo.toml 冻结串同步成
  `rust-version = "1.101"`；分支保护里的必需检查名一并换成 `MSRV (1.101)`。
- 依赖 pin 再追一格：`trit-core` / `trit-orch` 从 `d26681d8`（2026-12-06）抬到 `a68b4e98`
  （2026-12-08，25 个提交，含 `#1174 claim 尾斜杠修复`、`#1172 三值算子成绩单`、
  `#1170` `--witness` 完备网格、`#1175 serde_json` 清 advisory）。**这次带语义修正**：
  `paths_overlap` 现在抹平尾斜杠 —— `crates/a/` 能锁住 `crates/a/src/lib.rs`（改之前锁不住，
  两个执行器可以各拿一条"看起来不同"的认领同时写同一个文件）。新增 `tests/claims_scope.rs`
  两条回归测试钉住新语义与 `/` 边界。`Claim` / `ClaimStore` 签名未变，门与认领代码零改动。
- `serde_json` 1.0.154 → 1.0.157：对齐主库 #1175，清掉落在 1.0.154 上的两条 HIGH advisory。
  纯补丁级升级，`Cargo.lock` 只动这一个包，接口与行为无变化。
- CI 三个必需检查 workflow（`ci.yml` / `verified-core.yml`）接 `merge_group` 事件：队列条目跑在
  「main + 本批 PR」的合成树上，`github.ref` 是 `refs/heads/gh-readonly-queue/main/...`。
  必需检查必须两种事件都报 status，否则开了 Require merge queue 之后每个 PR 都会等一个
  永不出现的检查。`ci.yml` 的 `concurrency` 对队列条目不取消；变异门的基线回退到
  `merge_group.base_sha`；标签门在队列里不重判（标签挂在 PR 上、队列事件读不到，
  准入已由 PR 那一次判定过）。队列开关本身要仓库 admin，未在本次改动里打开。
- 依赖 pin 追到三进制主库 `bfxh/trit` 的 `main`：`trit-core` / `trit-orch` 从 `79542df8`
  （2026-11-23）抬到 `d26681d8`（2026-12-06，含 `prove` 自动流水线的规模闸、`--mod-n`
  与自包含证书那串 #1145–#1159）。`Cargo.lock` 随之多出 `trit-log`。本仓用到的
  `Claim` / `ClaimStore` / `paths_overlap` / `Ternary` 签名没变，代码零改动。
- MSRV 从 1.88 抬到 1.89：主库 workspace 自 2026-11-24（#640）起就声明 1.89，继续声称 1.88
  等于把 pin 卡在主库 11-24 之前那一小段（当时离 `79542df8` 只有 3 个提交）。CI 的 MSRV job
  与 `.github/required-checks.txt` 同步改成 `MSRV (1.89)`（`dtolnay/rust-toolchain@1.89.0`）；
  分支保护里的必需检查名一并换成 `MSRV (1.89)`，否则 PR 会等一个永不出现的 status。
  测试 510 条、mutation 502 条。

### Added
- `branch update` / `publish` / `pull` 的非快进拒绝拆成两个原因码：`non_fast_forward_behind`（目标落后于当前，回退）与 `non_fast_forward_diverged`（与当前分叉）；HTTP 状态仍是 409，错误文案与 remediation 分别给对应下一步。
- `serve --token-file` 支持分支维度授权：token 行可加 `allow=main,release-*` / `deny=release-secret`（`*` 任意长度、`?` 单字符，deny 优先）；无 ACL 字段的旧 token 兼容不变。被拒的 publish 回 403 `ref_forbidden` 并落 `deny` 审计事件，不写 ref。
- 新增 `branch update <ref名> <提交id>`（`src/branch.rs`）：把命名 ref 快进到目标提交，
  `target` 是当前值的后代才允许；回退、分叉、目标不存在一律 `NonFastForward` 拒绝，
  不静默改写。已指向目标时是 no-op（不写事件、`state_digest` 不变）。ref 是标签，
  只动 `.tritvcs/refs/<名字>`，不切工作树、不动 HEAD。新增 5 条测试。

### Fixed
- 修复 Windows 盘符路径逃逸（#60）：`safe_join` 改用 `Path::components`，拒绝
  `Prefix`/`RootDir`/`ParentDir` 以及含 `:` 的路径段，覆盖盘符加正斜杠、
  盘符加反斜杠、盘符相对路径和 NTFS 流式文件名；`checkout` 与 `materialize`
  共用这一入口。新增 1 条路径逃逸回归、1 条 mutation；测试 495 条、
  mutation 492 条。
- 修复 `Store::get_file` 按 `FileMap.size` 直接预分配导致的 capacity overflow（#64）：
  不再按声明值预留容量，先拒绝超过平台 `isize::MAX` 的 size，逐块读取并累加实际
  长度，要求最终等于 `size`；每块增长改用 `try_reserve`，分配失败返回 `BadMap`
  而不是 panic。还原逻辑拆到 `src/store/file.rs`，`src/store.rs` 保持模块预算内。
  新增 2 条测试、2 条 mutation；测试 497 条、mutation 494 条。
- 修复 `serve` 的百分号解码 panic 与连接槽泄漏（#71）：`percent_decode` 改为字节级
  `hex_value` 解码，不再对 `&str` 做可能落在 UTF-8 字符内部的字节切片；`?=%aé`
  这类未鉴权查询不再 panic。连接计数改由 `ConnectionSlot` 的 `Drop` 归还，
  `handle_conn` 即使 panic 也不会把默认 `max-conn 8` 永久耗成 503。新增 3 条测试、
  2 条 mutation；测试 500 条、mutation 496 条。
- 修复 `accept` 回执密钥打码覆盖不足（#68）：`redact()` 改为多层，先整块吞掉
  PEM 私钥块，再按 `TOKEN=`、`AWS_SECRET_ACCESS_KEY=`、`Authorization: Bearer`
  等字段名打码值，并识别整行裸 40 字符 AWS 密钥；最后补全 `ghs_`、`ghu_`、
  `glpat-`、`AKIA`/`ASIA`、`xox[baprs]-`、`sk_live_` 等裸 token 前缀。新增 3 条
  测试、2 条 mutation；测试 503 条、mutation 498 条。
- 修复 Windows 上 `Journal::open` 与并发追加的读竞态：打开日志时的初始读取改在
  `journal.lock` 内完成，避免读到另一个进程写到一半的 JSON 而误报 `BadLine`；
  `append` 原有的按文件长度重读保持不变。`journal_process` 失败时同时输出子进程
  stderr，后续 CI 红可直接看到具体错误。新增 1 条锁等待回归、1 条 mutation；
  测试 504 条、mutation 499 条。

### Added
- 补全只读孤立扫描的保留根（G5 前置）：`audit orphans` 除 HEAD/refs/index 外，还把 journal 里的
  stage/commit/ref/adopt/pull/publish/signature/force/checkout/merge 事件、accept/attestation
  sidecar 的树与基线算入可达闭包；delta 块沿 pack 偏移反查并保留 base 块。避免把回执树、
  attestation 的 witness、只被历史事件引用的对象和仍在支撑新 delta 块的旧块误报为孤立对象。
  新增 4 条测试、4 条 mutation；测试 494 条、mutation 491 条。
- 新增只读孤立对象扫描（G5 前置）：`trit-vcs audit orphans [--json]` 从 HEAD、refs、
  staged index 出发遍历 commit → tree → file_map → chunk，并把 parents、witness、
  claim_set、intent.base 算入可达闭包；输出对象总数、可达数、`unreferenced_ids` 与
  `missing`。只读不删除；存在缺失对象时退出码非零，只有未引用对象时为零，避免把
  “当前根到不了”直接当成垃圾。新增 5 条测试、3 条 mutation；测试 490 条、
  mutation 487 条。
- 新增 10 进程并发写回归（G5）：`tests/journal_process.rs` 起 10 个真实子进程同时
  打开并追加同一本 journal，要求 10 条事件、seq 0..9 连续、writer 集合不重；
  覆盖 OS 级排他锁与“拿锁后按文件长度重读”的组合。测试 485 条、mutation 484 条。
- 修正 Windows 跨进程锁冲突误报（G5）：`fs2` 抢锁失败在 Windows 返回
  `ERROR_LOCK_VIOLATION`（33），Rust 侧是 `Uncategorized`，原来只认 `WouldBlock`，
  会被降级成 IO 错误。现在 `src/fslock.rs` 把 33 也归 `LockError::Locked`，
  `claims_locked` / `journal_locked` 与跨进程等待语义一致。新增真实子进程持锁、
  子进程被 kill 后内核释放锁的回归，以及 Windows 错误映射回归；2 条测试、1 条 mutation；
  测试 484 条、mutation 登记 484 条。
- 仓级日志锁 `journal.lock` 改用 OS 级排他锁（G5）：与 `claims.lock` 共用 `src/fslock.rs`，
  进程被 `SIGKILL` 后由内核释放，残留锁文件仍可被下一次 `append` 正常打开；保留原有
  5 秒重试与 Windows `PermissionDenied` 退避；锁文件保留不删。新增 1 条残锁回归、
  1 条 mutation；测试 482 条、mutation 登记 483 条。
- 跨进程状态锁改用 OS 级排他锁（G5）：`claims.lock` 不再靠 `create_new` 的文件存在表示持锁，
  改用 `fs2` 排他锁；进程被 `SIGKILL` 后由内核释放，残留锁文件仍可被下一次写正常打开。
  另加进程内路径表，防止 Windows 同进程两个句柄同时拿到锁；锁文件保留不删，避免
  “旧 inode 等待者”和“新建 inode 写者”各持一把锁。新增 1 条残锁回归、1 条 mutation；
  测试 481 条、mutation 登记 482 条。`journal.lock` 随后也迁移，见上条。
- 外部信任文件错误独立成 `handoff_trust_file_bad`：`--trust-file` 读取失败、JSON 损坏、
  严格入口拒绝旧裸文件、未知 schema/版本都归这个 kind，不再混进 `handoff_usage`。
  新增 1 条 mutation；mutation 登记 481 条。
- 严格信任入口版本化：`--require-external-trust` / `--require-evidence` 现在只接受
  `trit-external-trust-v1` 信封，旧式裸 `keys.json` 在这两个入口直接判红；默认
  `--trust-file` 路径仍兼容裸文件。新增 2 条 mutation；mutation 登记 480 条。
  边界：默认路径仍可收旧式文件，版本化只在严格入口强制。
- 外部信任文件版本化：`--trust-file` 新增 `trit-external-trust-v1` 信封，字段为
  `schema`、`version`、`trust`；旧式裸 `keys.json` 仍按原样兼容。带 `schema`/`version`
  的文件必须是完整信封，未知 schema/版本或多余字段直接拒绝，避免把别的 JSON 当信任表。
  新增 2 条 mutation；mutation 登记 478 条。边界：裸 `keys.json` 仍没有版本标记。
- 严格证据完整性：`handoff-verify --require-evidence` 必须同时给 `--trust-file FILE`，并要求包内
  同时带 `attestation` 与 `accept-receipt`；回执必须带签名，签名、角色与吊销都按外部信任表核对。
  缺 attestation 或缺回执分别判红，避免“外部信任表有了、证据被整段省掉仍通过”。新增库函数
  `handoff::verify_with_required_evidence`。新增 4 条 mutation；mutation 登记 476 条。
  边界：这是显式严格开关，默认 `handoff-verify` 仍兼容只有部分证据或只与包内 keys 自洽的旧包。
- 强制外部信任入口：`handoff-verify --require-external-trust` 必须同时给 `--trust-file FILE`，
  缺信任表直接按 Usage 拒绝，不再允许省略后退回包内 `keys.json`；`verify_with_trust_store`
  的文档也明确这条路径不回退。新增 1 条 mutation；mutation 登记 472 条。边界：这仍是调用方
  显式选择的开关，默认 `handoff-verify` 继续兼容只与包内 keys 自洽的旧包。
- 交接包接外部信任表：`handoff-verify --trust-file FILE` 用调用方从仓外提供的完整 `TrustStore`
  验 attestation 与 accept 回执签名，优先于单公钥 pin 和包内 `keys.json`；库函数
  `handoff::verify_with_trust_store` 直接接收信任表。外部信任表下未签名回执一律判红，带签名回执
  按外部表条目核指纹、加入时间、吊销时点与 `author`/`auditor`/`release` 角色后验签；attestation
  也不再强制要求包内 `keys` 部件。`--trust-file` 与 `--attestation-key`/`--accept-key` 互斥，
  同时出现直接拒绝。新增 5 条 mutation；mutation 登记 471 条。边界：默认不传 `--trust-file` 时
  仍只与包内 keys 自洽；外部文件直接反序列化为 `TrustStore`，当前没有单独 schema/版本字段。
- 回执签名接外部 pin 并进审计：`handoff-verify --accept-key HEX` 用仓外公钥钉住 accept 回执签名，
  提供 pin 时未签名回执一律判红；不传时仍按包内 `keys.json` 核对指纹/加入时间/吊销/角色。
  `audit` 也按当前信任表复验带签名回执，坏签名报 `receipt_signature_bad`。新增 3 条 mutation；
  mutation 登记 466 条。边界：pin 非强制，外部 pin 不携带角色/吊销策略。
- AcceptReceipt 可选签名：`--verify-accept` 可再配 `--accept-sign-key FILE`，用信任表内
  `author`/`auditor`/`release` key 对回执正文签 Ed25519；签名写进回执对象，回执 id 随签名变化，
  未签回执保持旧格式。`handoff-verify` 对带签名回执复算 key_id 指纹、加入时间、吊销时点与角色，
  再验签；签名被替换判红。新增 2 条回归（handoff 正向/签名替换判红，CLI 写入可验回执）；
  mutation 登记 463 条。边界：回执签名仍只信包内 `keys.json`，未接外部钉住公钥。
- 操作级状态快照与持锁崩溃恢复（G5 Phase 1）：每个 `with_operation` 在写 `op_begin` 前把
  `HEAD`、`index.json`、`refs/**`、`policy.json`、`claims.json`、`keys.json` 的原始字节快照到
  `.tritvcs/txn.tmp/`，`meta.json` 落盘后原子改名为 `.tritvcs/txn/`，`op_begin` 增加 `txn_id`。
  下一次拿 `claims.lock` 的写操作先恢复：无匹配 `op_begin` 的快照在状态未变时丢弃；有 `op_begin`、
  无 `op_result` 的从 `before/` 回滚并补 `status=failed`、`recovered=true` 的收口；已有 `op_result`
  的只校验 `state_after` 后清目录。`meta`/备份缺失或摘要对不上报 `RepoError::TxnCorrupt`（kind
  `txn_corrupt`）；`audit status` 对残留 `.tritvcs/txn/` 报 `txn_pending`，顶层 `verify` 因此判红。
  清理先原子改名为 `txn.trash` 再删，避免删到一半留下无 `meta.json` 的不可恢复现场。新增 3 个库面
  回归（回滚并收口、孤儿快照丢弃、坏 `meta.json` 失败闭合）与 1 个 CLI 回归（残留事务让 `verify` 报 `txn_pending`）。
- 崩溃回滚回收本次操作新增对象：`meta.json` 记操作开始时的 pack/index 字节水位；恢复时先回滚状态并校验
  `state_digest`，再按水位截断对象库尾部，回收操作体写入但未被已提交状态引用的块和索引行；历史对象都在水位之前，
  不受影响。旧 `meta.json` 没有 `objects` 字段时跳过对象截断，只恢复状态文件。水位比当前文件长时报
  `StoreError::BadWatermark`（kind `store_bad_watermark`），不反向撑大文件。新增 1 个库面回归：模拟操作写完对象
  后崩溃，下一次写必须把对象库恢复到操作前水位。边界：只回收崩溃操作追加的尾部，不处理历史已索引但不可达的孤立对象。
- 对象写入加 RAII 尾部租约：`put_chunk` 在追加 pack 前记水位，正常写完才 `commit`；索引追加失败、提前返回或
  可展开的 panic 由 `Drop` 把 pack/index 截回写前状态，不再留下“payload 已写但索引没写”的尾块。新增 1 个库面回归：
  把 `index.jsonl` 设为只读制造追加失败，断言 pack 长度回到 0 且后续写仍成功。`SIGKILL`/断电不跑 `Drop`，仍由事务
  快照里的持久水位兜底。
- 原子初始化：`Repo::init` 先在 `.tritvcs.init` 里建好 `objects`，写完才原子改名为 `.tritvcs`；准备阶段失败由
  `InitStage` 的 `Drop` 清掉临时目录，下一次 `init` 也会清掉崩溃残留。目标已存在时仍按旧行为 `Repo::open`，不覆盖
  已有状态。新增 2 个库面回归：残留准备目录不进入仓库、重复 `init` 保留已有 marker；边界仍是单写者初始化，没有跨进程
  init 锁。
- 正常失败操作对象回收：`finish_operation_locked` 在 `status=failed`、body 没有追加任何事件、且
  `state_after == state_before` 时，按事务 meta 的对象库水位截掉本次 body 写入的 pack/index 尾部；状态变过或
  body 已追加事件则不动，避免删除可能被半截状态或日志引用的对象。新增 1 个库面回归；边界是只回收“未改状态且未追加
  事件”的失败，不做状态回滚。
- 库面 `Repo::verify` 接审计对账：先做对象/提交/证据体检，再复用 `audit::status`；日志缺失、HEAD 漂移、开放操作
  或对账 issue 一律返回 `RepoError::AuditFailed`，不再让库面调用方看到“对象库绿”的假绿。只体检对象层的调用改为显式
  `Repo::verify_objects`；顶层 `verify` CLI 仍分两层报 `verify_objects` / `verify_audit`。新增 1 个库面回归；mutation
  登记 453 条。
- `handoff-verify` 支持仓外钉住 attestation 公钥：新增 `--attestation-key HEX` 与库函数
  `verify_with_attestation_key`。提供时只用这把公钥验签，并要求 `key_id` 指纹与它一致；包内 `keys.json`
  不再充当签名根。未提供时保持旧行为，仍用包内信任表自洽验签。新增库面与 CLI 回归；mutation 登记 459 条。
- 交接包携带并离线复核 attestation：`handoff` 把 `keys.json` 和匹配提交的 `attestation` sidecar 作为
  `keys` / `attestation` 部件装配；`handoff-verify` 重算对象 hash，核对 key_id 指纹、加入时间、吊销时点、角色，
  并验签 attestation 的 commit/树/父树/witness 绑定。带 attestation 却缺 keys 部件判红；没有 attestation 的旧包
  仍可验。新增 1 条集成回归；mutation 登记 458 条。包内 keys 只用于自洽验签，不是外部信任根。
- 交接包携带并复核匹配的 accept 回执：`handoff` 只挑目标树与第一父树都等于提交的 `accept` 事件，把
  `AcceptReceipt` 对象作为 `accept-receipt` 部件装配；`handoff-verify` 在没有对象库时也解回执、重算 id，
  并核对树/第一父树。新增 1 条集成回归（正向 + 回执绑错父树判红）；mutation 登记 456 条。
- 交接包携带并离线复核 commit witness：`handoff` 装配时把 `commit.witness` 作为 `witness` 部件写入包；
  `handoff-verify` 在没有对象库时也重算字节 hash、解 in-toto witness、核对树/第一父树/通过状态。commit 没有
  witness 却带 `witness` 部件同样判红。新增 1 条集成回归；mutation 登记 454 条。
- 顶层 `trit-vcs verify` 接审计对账：改用 `Repo::open_for_audit` 打开，对象/提交检查后复用
  `audit::status`；`journal_missing`、`head_mismatch`、`journal_broken` 等 issue 以及
  `open_ops > 0` 的未收口操作都直接判 `verify_audit` 失败，`--json` 同时返回 verify 读数与 audit 报告。新增 5 个 CLI 回归，覆盖
  干净仓、删日志、回滚 HEAD、漏记 commit 与未收口操作。
- 策略变更原因/工单绑定：`Policy` 新增 `require_policy_reason`（默认 false），`policy set` 新增
  `--require-policy-reason`、`--policy-reason TEXT`、`--policy-ticket TEXT`。打开后每次变更必须带非空原因，
  关闭这条开关的变更自身也必须说明原因；原因与工单只进事件和签名载荷，不写入 `policy.json`。带原因/工单或
  `require_policy_reason` 的策略写 `trit-policy-v6`，规范载荷在 `require_signed_policy` 后加入
  `require_policy_reason`，并在 `policy_principal_quorum` 后加入 `policy_reason`/`policy_ticket`；v6 事件必须
  显式带这四个字段。审计对缺/非法/空原因与缺工单报 `policy_bad`，篡改原因/工单/开关会使签名失效；
  v1/v2/v3/v4/v5 事件继续按旧语义重放。
- 策略每角色最低签名数：`Policy` 新增 `policy_role_thresholds`（默认空，只记大于 1 的角色），
  `policy set --policy-role-threshold ROLE=N` 可重复；键必须在 `policy_roles` 中，未写的角色仍要求 1 个签名，
  `policy_threshold` 不得小于各角色最低数之和（最多 16）。非空角色阈值写 `trit-policy-v5`，v5 规范载荷在
  `policy_roles` 后固定加入 `policy_role_thresholds`，再放 `policy_principal_quorum`。调低阈值、降低角色最低数、
  改角色或关闭严格策略时仍先满足旧/新阈值与旧/新角色最低数；总签名数取阈值较大者、角色最低数合计与角色数的最大值，
  每个角色还要单独达到其最低数。审计新增 `policy_role_threshold_insufficient`；v5 事件缺/非法
  `policy_role_thresholds` 报 `policy_bad`，字段进入 v5 签名载荷，篡改会使签名失效；v1/v2/v3/v4 事件继续按旧语义重放。
- 策略主体计票：`Policy` 新增 `policy_principal_quorum`（默认 false），`policy set --policy-principal-quorum`
  打开后阈值按不同 `principal` 而不是不同 key 计数，同角色同主体的多把 key 只算一个主体；自定义角色集合写
  `trit-policy-v3`，打开主体计票写 `trit-policy-v4`，v4 规范载荷在 `policy_roles` 后固定加入
  `policy_principal_quorum`。开启/关闭开关、调低阈值或改角色时仍先满足旧/新阈值与角色并集，且只要当前或新
  策略开主体计票，就同时要求不同 key 与不同主体数达到阈值。审计新增 `policy_principal_insufficient`；
  `policy_principal_quorum` 必须进入 v4 签名载荷与事件，缺失/非布尔报 `policy_bad`；v1/v2/v3 事件继续按不同
  key 重放。
- 策略角色集合与混合角色批准：`Policy` 新增 `policy_roles`（默认 `["auditor"]`，最多 4 个），
  `policy set --policy-role auditor|release` 可重复；只开放 `auditor`/`release`，拒绝空、重复、未知角色，
  `policy_threshold` 不得小于角色数。`require_signed_policy` 生效时，本次所需签名数取当前/新阈值与
  当前/新严格策略角色并集长度的最大值，每个角色至少一把有效且不同的 key；调低阈值、删除角色或关闭
  严格策略也必须由旧角色批准。默认 `auditor` 仍写 `trit-policy-v2`；自定义角色集合写 `trit-policy-v3`，
  规范签名载荷按 `schema`/`action`/`session`/五个开关/`policy_threshold`/`policy_roles`/旧新摘要/
  `signed_at_ms`/`key_id` 固定顺序编码，v2 事件不新增未签名字段。审计新增 `policy_role_missing`，
  多角色策略还要求不同角色由不同主体批准，同一主体跨角色报 `policy_role_principal`；
  v1/v2/v3 事件都可重放；`policy --json`、`policy set` 输出与 README 同步 `policy_roles`。
- 显式 `--force` 的审计事件 `trit-force-v1`：`publish --force` 非快进改写与 `pull --force`
  （本地/HTTP 客户端）成功应用后追加 `force` 事件，记录 action/transport/side/name/op_id/commit/
  previous/reason 与前后状态；审计要求同 op_id/side 的成功 `trit-sync-v1` 事件带 `forced=true`，
  publish 的 previous 还必须与该同步事件一致。
- `auth`/`deny` 记录 TCP 对端地址：服务端从连接取 `peer_addr().ip()` 写入 `source`（不记临时端口，
  不采信 `X-Forwarded-For`；反代后为代理地址）。`trit-auth-v2` 与 HTTP 入口的 `deny` 都带该字段；
  旧事件可缺，出现时审计要求是合法 IPv4/IPv6。带 `source` 的 HTTP `deny` 还必须对上前面同
  `request_id` 的 `allowed` 鉴权，且 `source`/`actor` 一致；旧无 `source` 的拒绝事件不追溯。
- 策略阈值多签：`policy set` 新增 `--policy-threshold N`（默认 1，范围 1..16），`--sign-key` 可重复。
  `policy` 事件升级为 `trit-policy-v2`，记 `policy_threshold` 与 `signatures[]`（每项 key/签名/时间），
  每份 Ed25519 签名覆盖旧/新摘要、五个开关、阈值、session、时间与自己的 key_id。`require_signed_policy`
  生效时，本次所需签名数取当前与新阈值较大者；每把 key 必须是信任表里不同的 `auditor` key。调低阈值
  也必须先满足旧阈值；重复 key 报 `policy_signature_duplicate`，有效签名不足报
  `policy_signature_insufficient`。旧 `trit-policy-v1` 单签事件保持兼容。
- `policy set --sign-key` 可选 Ed25519 签名：`policy` 事件记录 `previous_policy_hash`/`policy_hash`、
  `algorithm`/`key_id`/`signature`/`signed_at_ms`；签名覆盖旧/新摘要、五个开关、session、时间与 key_id。
  新增 `require_signed_policy` 开关：开启后，后续策略变更必须签名，开启这条的事件自身也必须签名；
  签名 key 还必须是信任表里 `auditor` 角色的 key（否则报 `policy_signer_role`）。
  审计验信任/指纹/角色/签名时点吊销/签名和 previous 链，缺签名报 `policy_unsigned`，签名不符/不受信/
  角色不符/已吊销分别报 `policy_signature_invalid`/`policy_signer_untrusted`/`policy_signer_role`/
  `policy_signer_revoked`。
- `checkout --force` 独立审计事件 `trit-checkout-v1`：强制检出实际放行未提交改动时追加
  `checkout` 事件，记录目标提交、前缀、被放行条数/前 8 条路径/完整集合摘要、写入/跳过数与前后状态；
  审计要求 `force=true`、`dirty>0`、脏样本不超限且 `state_before`/`state_after` 相等（检出只改工作树）。
  普通 `checkout` 与 `sparse` 仍只改工作树、不进入 `state_digest` 对账。
- MCP `log` 新增 `all` 参数：`all=true` 走 `Repo::query_all` / `log_all`，可看到 merge 的侧分支；
  默认仍只走第一父链，保持原有输出与 token 预算。
- 中央仓本地 `publish` 的缺父闭包改走全部父图：`bundle::missing_ancestors` 用显式栈逐父补齐并去重，
  多父/嵌套 merge 的侧分支提交对象不再漏收；封顶 `ANCESTOR_CAP` 不变。
- Git 桥保真 v2：`git-import` / `git-export` 默认保留完整多父图，不再拒绝 merge；`--first-parent`
  仍是显式降级。导入按 `rev-list --reverse --topo-order` 逐提交重建所有父，导出用
  `commit-tree -p` 复原 Git merge；提交模型 `parents` 支持多父，`log --all` 可查看全图。导入仍把
  Git 作者/提交者/时间/原始 parents/签名状态写进提交证据，导出恢复作者与提交时间。两个方向都落
  `git_bridge` v2 事件（成功/失败、first_parent、提交数、文件数、merge 数、元数据数、map digest）；
  已有 HEAD 的目标仓会保留旧历史（trit 根挂旧 HEAD）；物化会删除树外文件并 `reset --hard`，
  目标目录不能含要保留的未提交/未跟踪内容；Git 签名信任映射与 submodule 仍未搬（标签名见下一条）。
- Git 桥标签名往返：`git-import` 读 `refs/tags`，把指向已导入提交的轻量/附注标签名写进证据
  （`git-tag:` / `git-tag-annotated:`），不在导入图里的标签计入 `tags_skipped`；`git-export`
  从证据重建轻量标签，附注标签的 message/签名不保留、计入 `annotated_tags_degraded`。`git_bridge`
  v2 事件增加 `tags`/`annotated_tags`/`tags_skipped`：图外标签只计数、不保留名字，不凭空造标签；
  submodule 仍未搬。
- 每 actor 独立 token：`serve --token-file` 改为逐行解析 `<token> [actor]`（空行与 `#` 注释忽略，
  最多 256 条，token 16–256 字节且不得重复），同一服务端可按 Bearer token 把 `auth` 事件的
  actor 区分到不同主体；逐行 actor 优先，缺省退回 `--actor`，再退回 `bearer:unidentified`。
  鉴权仍对每条 token 做常量时间比较并扫完整表；所有 token 权限相同，不是密码学用户身份。
  客户端 token 文件仍只接受单条，多条直接拒绝，避免把服务端 token 表当客户端凭据。
- 审计 L2 首批（`docs/AUDIT-STRENGTH.md`）：`trit-vcs audit status/verify/reconcile` 把哈希链日志对账到
  当前 `HEAD`/refs/索引/策略/认领账本/对象闭包，`audit log/show` 可按事件类型与序号查；
  `--json` 输出 `ok/level/chain_ok/events/issues`，有 issue 时退出码非零。新增 `Repo::state_digest`
  （HEAD + refs + index + policy 原始字节 + claims 原始字节，canonical JSON 后 BLAKE3，不把 journal
  算进去避免循环自证）；`stage/ref/adopt/commit/claim_*` 事件带 `state_after`，`adopt/claim` 补
  `path_list`。`Journal::append` 加 `journal.lock` 单写者锁，拿锁后按文件长度重读，8 线程 × 20 条
  并发测试不丢事件/不重 seq；Windows 上锁文件和日志的瞬时 `PermissionDenied` 走退避重试，不把
  杀毒扫描误判成日志损坏。提交落 `ClaimSet` 不可变快照（`Commit.claim_set`），`verify` 校验对象
  摘要；`accept` 执行落 `AcceptReceipt` 对象 + `accept` 事件，记录每条判据 exit/超时/输出摘要；
  `publish/pull` 也进链（publish 记 previous/forced）。`Repo::open_for_audit` 让坏 journal 也能先出结构化
  `journal_broken` 报告，而不是在打开仓库时只剩一句 IO 错误。关键状态变更改为写前协议：
  `Repo::begin_operation` 在 `stage/commit/set_ref/adopt/claim_*/policy` 动手前落 `op_begin`（含 `state_before`），
  `finish_operation` 落 `op_result`（含 `status`/`state_after`）；崩在中间会留下 `op_open` 或
  `op_state_gap`。提交门拒绝也落 `gate` 事件（action/decision/reason/session/state_before/state_after），拒绝不再无账。
  `trit-vcs policy [--json]` 查看策略，`policy set --owner ... [--require-witness] [--require-intent]` 整份替换并落
  `policy` 事件（session/开关/policy_hash/state_before/state_after）；手工改 `policy.json` 仍会被
  `state_drift` 或下一次 `op_state_gap` 抓出来。`merge` CLI 与 MCP 改走 `merge_audited`：合并只写对象库、
  不改状态，但同样落 `op_begin` + `merge`（输入、树、冲突数、state_after）+ `op_result`；有冲突是完成结果，
  不是错误，审计不因此判红。`serve` 的鉴权失败也落 `auth` 事件（decision/reason/method/path/status，
  state_before/state_after 同值；不记 token 与请求头）；只记带 `Authorization` 的失败和 `POST /v1/publish`
  的失败，裸健康探针不进账，避免扫描器刷爆日志。`auth` 事件由审计做字段/401/状态检查。
  新增请求身份关联 v2：`serve --actor` 配置 1–128 字节、无控制字符的服务端身份；每个成功解析的
  请求生成独立 64 位十六进制 request id，成功/失败鉴权都落 `trit-auth-v2`，响应通过
  `X-Trit-Request-Id` 回传同一值。放行 actor 只取服务端配置，未配置时记 `bearer:unidentified`，
  不采信客户端 actor 头；客户端 `X-Trit-Actor` 不能伪造审计主体。旧的无版本拒绝事件保持兼容；
  未知 schema 判红；新版缺合法 request id、放行缺 schema 或合法 actor 都判红。publish/pull 的请求形状或业务拒绝
  详情也带 request id/actor。该 actor 是部署配置而非每用户密码学身份；来源地址现由 `source` 记录（旧事件可缺）。
  新增成功同步关联 `trit-sync-v1`：客户端生成恰好 64 个 ASCII 十六进制字符、不做首尾裁剪的 `op_id`，
  publish 通过 `X-Trit-Op-Id`、pull 通过查询参数发送；服务端成功响应回传
  `X-Trit-Request-Id`/`X-Trit-Op-Id`，由客户端核对，source/central/client 成功事件记录同一组关联号、
  transport/side/stage 与前后状态。本地同步只使用 op id；旧客户端不带 op id
  仍被接受并由服务端补生成，旧的无版本 publish/pull 事件保持兼容。反向不兼容：新版客户端要求旧服务端
  成功响应也带合法且匹配的关联头，否则明确拒绝，不误报成功。审计新增 `sync_bad`、
  `sync_auth_missing`、`sync_duplicate`，拒绝畸形关联字段、非法阶段组合、同侧复用 op id，以及
  中央 HTTP 成功事件缺同 request_id 的前置放行鉴权。同步闭包补齐提交引用的 `claim_set`/`witness`
  证据对象，pull 物化前缺证据即拒绝；冻结的提交、bundle 与 journal 格式未改。跨仓仍无原子事务，
  中央 `response_sent` 只表示响应体已写出，不表示客户端已应用。
  服务端 publish 被业务规则拒绝（非快进、对象流坏、ref 非法等）落 `deny` 事件：
  action/decision/reason/message/detail 与同值 state_before/state_after，仍不记 token；
  进入仓库锁之前的请求形状错误（缺 ref、缺 X-Trit-Tip、坏 tip、空/超大 body）也先落
  `deny`（reason=missing_ref/missing_tip/bad_tip/bad_body_size，带 status/length），
  不再“400/413 先回、账本没影”。服务端 pull 的缺 ref/未知 ref/清单不完整也落 `deny`
  （reason=missing_ref/unknown_ref/…，带 ref/prefix/status）；审计新增 `deny_bad` / `deny_no_state`。客户端 `pull` 在应用回执时被拒（脏工作树、
  非快进、清单/历史完整性不通过）也落本地 `deny`，`reason` 用 `worktree_dirty` /
  `non_fast_forward` 等，事件只记 ref/prefix（拿到回执后加 tip），不落路径正文。全量 pull 还会在发请求前
  先扫工作树，脏就不下载对象，避免“拒绝已记账、对象已入中央库”的写前缺口。
  新增受审计信任表 v0：`trit-vcs key add/revoke/rotate/list` 读写 `.tritvcs/keys.json`，`add`/`revoke`/`rotate`
  走 `op_begin/op_result` 并落 `key` 事件（action/key_id/principal/role/session/keystore_hash/
  state_before/state_after）；重复 key、未知 key、已吊销 key 明确拒绝，不静默覆盖。`state_digest`
  在 `keys.json` 存在时纳入其原始字节：首次 add 的 state_before 是“文件不存在”的摘要，
  state_after 是“文件已存在”的摘要；之后手改/删 keyset 会被 `state_drift` 抓出。当前只做
  key 元数据信任（重复/未知/已吊销 key 拒绝）；信任表本身不做整表签名，验签由下面的签名层负责。
  新增 Ed25519 提交签名：`key init --out <私钥文件>` 生成 `trit-key-v1` JSON，`key add --key-file`
  只把公钥和 `ed25519:<BLAKE3(公钥)>` 指纹写进信任表；`commit --sign-key FILE` 对提交 canonical 对象字节
  做 `verify_strict` 可验的签名，落 `signature` 事件（commit/key_id/algorithm/signature/signed_at_ms/
  state_before/state_after），签名是 sidecar，不改变提交 id，也不改提交事件。`audit` 新增
  `signature_bad` / `signature_commit_missing` / `signer_untrusted` / `signer_revoked` / `signature_invalid`；
  吊销按 `signed_at_ms` 判断，吊销前的历史签名仍可验。私钥不进 argv、不进日志、不进仓库事件。
  新增密钥轮换：`key rotate --old-key-file --new-key-file --reason --owner` 让旧钥和新钥对同一份
  `trit-key-rotate-v1` 声明各签一次，旧记录按 `revoked_at_ms` 吊销，新记录继承 principal/role 并记
  `rotated_from`；`key` 事件新增 action=rotate、old_key_id、rotated_at_ms、双公钥、双签名。`audit`
  新增 `key_rotation_mismatch`，复验双签、指纹、吊销时间和信任表谱系；手改 `rotated_from` 或塞一条
  坏签名的 rotate 事件都会判红。轮换证明两把私钥参与，不把 `keys.json` 变成可信根。
  新增签名检查点 v0：`audit checkpoint --key-file --owner` 对包含当前 `op_begin`、但不含
  `checkpoint` 事件本身的事件前缀做 Merkle 根，`checkpoint` 事件记 height/head/merkle_root/previous/key_id/algorithm/signature/
  signed_at_ms；只有 auditor/release 角色能签。下一个检查点用 `previous` 接上一个检查点事件哈希。
  `audit` 新增 `checkpoint_bad` / `checkpoint_head_mismatch` / `checkpoint_merkle_mismatch` /
  `checkpoint_chain_mismatch` / `checkpoint_signature_invalid` / `checkpoint_untrusted` /
  `checkpoint_revoked` / `checkpoint_no_state` / `checkpoint_state_change`，重算前缀根、核高度和前驱、
  用信任表公钥验签。新增 `audit proof --checkpoint --event`：生成单事件 inclusion proof（兄弟路径）
  并复算。检查点仍在仓内 journal，单靠 inclusion proof 不能发现整条尾巴连检查点一起被删。
- 新增 witness 签名 attestation sidecar 与独立检查点外锚：`attest <commit> --witness FILE --key-file FILE
  --owner <宿主:会话id>` 用 `trit-attestation-v1` 绑定提交 id、原始 witness 摘要、树、实际第一父树、
  key_id、会话与签名时间；`admit --signed` 和 MCP `admit({signed:true})` 强制验签，普通 `admit` 默认
  保持未签名兼容。`policy set --require-signed-witness` 让新提交先要求 witness，并让普通准入要求有效
  attestation；旧无版本策略事件缺该字段按关闭处理，新版缺字段或显式非布尔值判红且重放按开启。
  签署与验签都限 `author`/`auditor`/`release`，拒绝签名早于信任加入时间或晚于吊销时间；同毫秒吊销不追溯。
  审计新增 `attestation_bad` /
  `attestation_revoked` / `attestation_invalid` / `attestation_duplicate` / `attestation_state_mismatch` /
  `attestation_missing`，复核事件/对象、op_begin 参数、成功 op_result、重复 sidecar、信任成员、公钥指纹、
  角色、信任时点、吊销、签名与提交/树/父树/witness 绑定；attestation 前后状态必须与 op_begin/op_result
  一致，严格策略下的无 witness 提交也判红。严格策略下提交后补签也被接受，不会因 sidecar
  晚于 commit 事件而误报。提交 id、Commit/witness 对象形状、bundle 与 journal 既有事件格式不变。
  `audit external-anchor` / `audit verify-external-anchor` 使用 `trit-external-anchor-v1`，由独立外部
  私钥签署检查点事件哈希、高度、head、Merkle 根、previous、外部 key_id 与签名时间；验证只认调用方
  明确传入且从仓外信任渠道钉住的公钥，不读仓内 `keys.json`，并重算当前前缀和到较新检查点的一致性。
  外锚文件拒绝覆盖；错误外部钥、坏签名、错摘要、删尾、换链与伪造较新检查点均拒绝。边界：仓内文件锚
  仍不是独立信任根；独立外锚的真实独立性取决于外部密钥保管与部署，不是透明日志、CA 或可信时间戳。
  测试：`src/attestation.rs` 9 条、`src/checkpoint/external.rs` 6 条、`tests/trust_cli.rs` 2 条、
  `tests/checkpoint_cli.rs` 新增 1 条，并补齐严格策略预检、审计旧策略兼容与共享状态锁接线断言；
  登记 26 条变异（签名绑定/摘要/信任时点/角色/重复/锁、严格策略、审计、CLI/MCP 与外锚信任边界）。
  本机分批复跑全部 281 条：280 条断言抓住、1 条登记死循环抓住，零存活、假杀、崩溃、超时、锁等待或无输出。
- 新增检查点间 consistency proof v0 与文件锚 v0：`audit consistency --from --to [--out]` 针对现有
  “奇数末节点复制”的 Merkle 树生成旧→新证明，`audit verify-consistency --from --to --proof` 严格
  核对 size/root/节点坐标并独立重算两侧根；坐标必须按 `(level, index)` 规范升序，重复、缺失、额外、
  越界、换位节点或坏兄弟哈希均拒绝。`audit anchor --checkpoint --out` 先核对检查点匹配当前仓库前缀，
  再把完整检查点事件包成 schema=1 文件；签名正确但 head/root 对不上的检查点拒绝导出。`audit verify-anchor` 与
  `audit verify --anchor` 复核事件哈希、检查点签名、信任/角色/吊销、同高当前事件、锚定前缀的
  head/previous/Merkle 根和到较新检查点的一致性；坏锚报 `anchor_bad` / `anchor_untrusted` / `anchor_revoked` /
  `anchor_signature_invalid` / `anchor_ahead` / `anchor_mismatch` / `anchor_consistency_failed`。
  证明与锚输出都用 `create_new` 拒绝覆盖。穷举 1–65 叶的所有旧前缀组合，并在 1 万叶、旧前缀
  4,321 叶上断言证明少于 64 个节点。文件锚只是调用方独立保管的已签检查点副本，不是独立 CA、
  透明日志或可信时间戳；只有旧锚时无法判断从未见过的后续事件是否存在，也不能抗仓库、锚副本和
  信任表被同一管理域整体改写。
- 新增认领变更 Ed25519 sidecar 签名 v0：`claims add/release --sign-key FILE` 与库面
  `add_signed/release_signed` 用 `trit-claim-sign-v1` 声明绑定 action、`op_begin` 哈希、完整
  `ClaimSpec`、操作前后状态、key_id/principal/owner 和签名时间，落独立 `claim_signature` 事件；
  `claims.json`、`ClaimSpec`、`ClaimSet` 与提交 id 均不改形状。写入前要求中央仓信任表成员、公钥/指纹
  匹配、`principal == owner`、角色 `author` 且未吊销；授权按操作时点重建，key 必须在 `op_begin` 前已有
  `key add/rotate` 信任事件，且到成功 `op_result` 前不能被吊销或轮换。
  `policy set --require-signed-claims` 可强制新的 add/release 必须签名，缺签名在写账本前报
  `claims_signature_required`；旧策略文件与历史未签名事件保持兼容。新 `policy` 事件带
  `schema: trit-policy-v1`，缺 `require_signed_claims` 会判红并按开启重放；旧无版本事件缺字段仍按关闭
  重放。`audit` 重建声明并核操作/事件顺序、完整认领字段、前后状态、成功收口、重复签名、操作时点信任/
  角色/吊销和 Ed25519 签名；签名 `state_after` 必须同时等于认领事件与 `op_result.state_after`。带公钥的
  `key add` 新事件记录公钥，历史事件缺公钥时才回退到最终 `keys.json`，两者不一致仍拒绝，新增
  `claim_signature_bad` / `claim_signature_missing` / `claim_signature_operation` /
  `claim_signature_untrusted` / `claim_signature_revoked` / `claim_signature_invalid`；审计按事件重放
  强制签名策略，并要求标记已签的认领事件在收口前确有 sidecar，不采信签名者回填的 `signed_at_ms`
  追溯授权。测试 `tests/claims_cli.rs` 从 1 条增至 7 条（签名流程与篡改矩阵拆入
  `tests/claims_cli/` 子模块，仍属同一测试二进制），覆盖签名 add/release、策略强制、
  历史未签名兼容、主体/角色/未信任/缺公钥/指纹错/操作前或操作中吊销/轮换、`op_result` 状态绑定，
  以及日志与信任表篡改。边界：签名证明中央仓账本变更历史，不认证导出的未签名 `ClaimSpec` 快照、
  跨机使用或本地信任表本身；`signed_at_ms` 仍是签名者自报时间，提交/检查点签名不能把它当可信时间戳，
  但认领授权已改为按事件顺序重建。`policy` 事件未签名，能删改它并重算整条 journal 的攻击者仍可绕过
  强制签名重放，需保留的签名检查点/文件锚才能钉住这段历史。
  测试：`src/audit.rs` / `src/audit/extra_tests.rs` 19 条、`tests/audit_cli.rs` 5 条、`tests/policy_cli.rs` 1 条、`tests/merge_cli.rs` 2 条、`tests/key_cli.rs` 4 条、`tests/checkpoint_cli.rs` 7 条、`src/keys.rs` 5 条、`src/checkpoint` 22 条、`src/signing.rs` 2 条（干净仓 L2、删日志 L0、坏 JSON 仍可审计、手改
  ref/HEAD 判红、accept 回执进链、开放操作/拒绝事件/失败操作改状态、策略变更进链与手改策略判红、合并事件与冲突后审计、错误 token 留 auth 事件、auth/deny 字段语义、非快进 publish 留 deny、publish 请求形状留 deny、脏工作树 pull 留 deny、服务端 pull 拒绝留 deny、key add/revoke 进链与手改 keyset 判红、重复/未知 key 拒绝、Ed25519 key init/add --key-file/commit --sign-key 进链与坏签名判红、key rotate 双签进链/旧钥吊销/新钥继承/二次轮换不回溯判红、抹 `rotated_from` 与坏轮换签名判红、checkpoint 双检查点链/高度与根/换根、换前驱、坏签名、无 op 链、Merkle proof 篡改判红、consistency 全前缀穷举/坏节点/坐标重排/空前缀伪造新根/大规模证明、文件锚坏签名/坏信封/同高换链/同摘要不同事件哈希/有效签名错前缀摘要/伪造新根/删尾/拒覆盖且原字节不变/陌生人/缺公钥/指纹错/角色错/签名时吊销/同毫秒不追溯/坏 JSON）；新增 40 条变异（原 19 条 + consistency 取错兄弟/折叠左右颠倒/不核兄弟坐标/空前缀不核新根/CLI 不验证明 + 锚不重算事件哈希/不验签/不核信任成员/不核公钥存在/不核指纹/不核角色/不核签名时吊销/同毫秒误追溯/不核同高事件/不核 head/不核 previous/不核 Merkle 根/不核锚定前缀摘要/不核旧到新一致性/输出覆盖已有文件 + `audit verify` 不因坏锚判红），本机 auth 2/2、policy/merge/deny/pull/keyset/signature/rotation/checkpoint/proof 各自抽跑均抓住，本轮新增 21 条 21/21 全抓；
  上一批 5 条写前/gate/失败状态变异仍保持 5/5，早先 3 条审计/锁变异仍全抓。随后认领签名新增
  29 条变异（签名门/CLI 策略/公钥指纹/主体/角色/吊销/声明绑定/事件引用/状态/成功收口/重复签名/
  缺 sidecar/策略重放/追溯信任/Ed25519 复验）；本机最小目标全量复跑 238 条：237 条断言抓住、
  1 条登记死循环抓住，零存活、假杀、超时、锁等待或无输出。本批尚未做：成功鉴权的 actor/request id。
- 新增单文件离线审计包 TVAB v1：`audit bundle --out ... --anchor ... --anchor-public-key ...` 导出完整
  journal、HEAD/index/policy/claims/keys/refs、独立外锚，以及由日志事件和当前状态独立推导的精确证据
  对象闭包；未被引用的孤立对象不进包。`audit verify-bundle ... --anchor-public-key ... --offline` 不打开
  现有仓库、不联网、不执行 witness 或 shell，先在独占临时目录重导对象并恢复封闭状态，再复验外锚、
  检查点成功收口、事件数、实际状态摘要、L2 审计和三方对象 ID 集合。merge 事件同时纳入结果树及
  ours/theirs/base 提交闭包，intent/回执/证明的 base 均按父树展开；`sparse.json` 不在历史状态摘要内，因此 TVAB v1 拒绝带 sparse 状态的
  导出与包内 sparse 部件。导出以同目录唯一临时文件写入并 `sync_all`，再用不覆盖目标的原子链接发布；
  包内 `keys.json` 只作历史状态，公钥仍须从仓外独立渠道钉住。TVAB 不改变冻结的 TVBD、提交、witness
  或 journal 格式，也不证明签者意图、可信时间、外部事实或外部私钥的真正独立保管。新增 11 条 CLI
  集成测试及容器、证据闭包、错误分类、检查点收口等库测试，登记 20 条 TVAB 变异，抽跑 20/20 全抓。
- 独立审查加固：inclusion proof 严格核叶数、事件下标、路径长度和每层节点存在性，幽灵叶与畸形路径
  拒绝；consistency proof 坐标必须规范升序且不重复；锚导出先核对当前仓库前缀；认领签名审计按
  `op_begin` 到 `op_result` 的日志顺序重建授权，拒绝操作前已吊销、操作中吊销或轮换，并核对签名状态与
  `op_result.state_after` 一致；认领、策略、信任表、提交签名、检查点、普通仓库状态写和独立审计事件
  写入共用 `claims.lock` 状态锁。公开 `append_audit`/`begin_operation`/`finish_operation` 也先抢锁，
  已持锁的内部调用走显式 `*_locked` 核心；`Repo::journal_mut` 收窄为 crate 内入口。拿不到锁报
  `state_locked` 并给出只读诊断命令，不教人删锁。新 `trit-policy-v1` 策略事件缺签名字段时审计判红且
  重放 fail-closed，显式非字符串或不受支持的 `schema` 也判红，旧无版本事件保持兼容。`key add`
  显式公钥复验 Ed25519 形状、指纹与信任表一致，历史缺字段或 `null` 仍兼容；对应四条变异均由
  断言抓住。对应变异覆盖证明边界/规范顺序/锚前缀/操作时点授权与结果
  状态/普通仓库写/公开审计入口/提交预检与中央仓 publish/pull/merge 共享状态锁，并修复旧 gate-denied
  变异锚点的歧义。提交预检与写入共用同一把状态锁；本地及服务端 publish/pull 在快进检查、物化与事件
  追加期间持有对应仓库的状态锁，merge 从 op_begin 到事件收口全程持有状态锁，避免检查点或其他写者
  插入快照与追加之间。
  281 条 Rust 变异全部声明最小 Cargo 目标（190 条库测试、91 条集成测试）；目标缺失或过滤后零测试
  直接判红，避免每条变异都重编整包。
- 跨机传输与鉴权（网络 v0）：`trit-vcs serve --dir <中央仓> --bind 127.0.0.1:7878 --token-file <文件>`，
  客户端 `publish/pull --remote http://host:port --token-file <文件>`。协议是自写的 HTTP/1.1 子集
  （`GET`/`POST`、`Content-Length`、一请求一连接、拒 `chunked`），只用 `std`；对象流 `TVOB`
  （magic + schema + 对象数，逐条 id/长度/载荷），收端**逐块重算 BLAKE3** 再入库。
  鉴权是 Bearer token（16–256 字节，常量时间比较，只从 `--token-file`/`TRIT_VCS_TOKEN` 进、不进 argv）。
  服务端发布要过三道闸：ref 名合法、tip 是提交且树闭包齐全（文件映射与所有块都在）、
  `merge_base(tip, current)==current` 才移动 ref；退历史回 409。
  边界：明文 HTTP 无 TLS（跨机套 SSH 隧道/反代）；对象数 100 万、单对象 32 MiB、body 256 MiB、
  连接 8、读写超时 30 s，超限回 413/503；网络面**不开放 force**。
  测试：`src/net` + `src/wire.rs` + `src/remote.rs` 单测 14 条、`tests/remote_cli.rs` 端到端 1 条
  （起 serve、发布、全量/前缀 pull、错 token 401、非快进 409、CLI 拒 force）；
  登记 4 条变异（token 比较恒真 / 对象流不看 magic / 收端不重算哈希 / 服务端不判快进），本机 4/4 全抓。
  401 提前拒绝时先排空 ≤1 MiB 请求体再回，避免 Windows 上带未读数据关连接发 RST、客户端连回执都读不到；
  客户端写 body 失败也先尝试读响应（401/413 以回执为准）。
- 跨仓认领账本：认领写在中央仓 `.tritvcs/claims.json`，多个工作树共享；`claims add/release/list/export`
  直接改它，`commit/preflight --claims <中央仓>/.tritvcs/claims.json` 即可用同一张表。
  `add` 做路径归一与在效相交检查（`claims_conflict` 并点名）、同 id 换 owner 拒绝（`claims_id_taken`）、
  `release` 只有 owner 本人能做（`claims_owner_mismatch`）；单写者 `claims.lock`；变更追加
  `claim_add`/`claim_release` 进中央仓哈希链。测试 `src/claims.rs` 7 条 + `tests/claims_cli.rs` 1 条
  （两个工作树共用账本、冲突阻断提交、导出快照可直接用于 `--claims`、审计链有记录）；登记 2 条变异（认领不查相交 / release 不核 owner），本机 2/2 全抓。
- 持久 sparse 索引：`.tritvcs/sparse.json` 记住前缀与基准树，前缀 `pull`/`checkout` 自动写、全量自动清；
  `status` 只扫该范围、只跟这棵树比，范围外没检出的文件不再被算成删除。新增 `sparse [--json]` /
  `sparse --clear`。测试 `src/sparse.rs` 3 条 + worktree/CLI/网络前缀 pull 各一条断言；登记 1 条变异（不采用持久范围），本机 1/1 抓到。
- `pull` 全量时把 HEAD 与索引一起落到被拉的提交（`Repo::adopt`），pull 完 `status` 立刻干净；
  拉之前先判快进与暂存区脏（`Repo::staged_paths`），不过就报 `NonFastForward` / `worktree_dirty`。
  带 `--prefix` 的 pull 仍不动 HEAD，避免范围外文件被算成删除。
- `trit-vcs handoff <提交id> --out <包>` 产出自带 `manifest.json` 的交接包：
  commit/tree/parents、intent、claims、冲突面、diff、改动文件的文件映射与内容；
  `trit-vcs handoff-verify <包>` 逐项重算，缺件/篡改/悬空引用一律判红。
  新增 `--bundle` 产出**单文件**形态（`TVHP` 容器，magic 与传输包 `TVBD` 故意不同 ⇒
  `import` 不会误收交接包、`handoff-verify` 不会误收传输包）；`handoff-verify` 认目录或单文件，
  两种形态共用同一套语义判据（包 id / diff / 冲突面 / 悬空），单文件不是"另一套校验"。
  容器收端逐块重算 BLAKE3，坏 magic / 坏 schema / 截断 / 部件数不符 / 载荷被改一律判红。
  测试 `tests/handoff_cli.rs` 12 条 + `src/handoff_bundle.rs` 7 条单测
  （含"删掉包里任意一个部件 ⇒ verify 必红"、语义篡改 diff、悬空引用、根提交无父、
  目录包与单文件包 package_id 一致、TVBD/TVHP 互不误收）；登记 9 条变异，本机 9/9 全抓。
- `intent.accept` 变成可机器验证的判据，**默认关**：`preflight` / `admit --verify-accept --claims FILE`
  才执行；执行前必须 `gate::check` 判 `Allowed`（只跑在效认领范围内的改动）。
  命令按 argv 切分，含 shell 元字符（管道、重定向、`$`、`;`、`&`、反引号、括号）直接拒 ——
  `sh -c` 会把提交内容变成任意脚本；
  单条超时默认 60 s，超时杀进程（Windows `taskkill /T`）且算**没通过**；输出留 2 KB 摘要并给常见 token 前缀打码；
  跑之前后各开一次新句柄体检，仓库被写坏（对象/事件/HEAD 变了）⇒ `accept_mutated_repo`。
  `src/accept.rs` 6 条单测 + `tests/accept_cli.rs` 4 条端到端（含"没给认领表 / 认领没覆盖 / 含元字符 ⇒
  一次都没执行"的 canary 证明，用会落盘的 `init --repo` 当探针而不是读文案）；登记 7 条变异，本机 7/7 全抓。
- CLI 层自己的失败也带上档位与下一步：`cli_usage` / `cli_local_io` / `cli_claims_unreadable` /
  `cli_path_missing` / `cli_path_outside_repo` / `cli_index_bad_tree` / `cli_techmap_unreadable` 七档；
  库层错误由 `CliFail::Repo` **原样透传**（档位与下一步仍归 `src/remediation` 那一份决定，CLI 不重讲规则）。
  新测试 `tests/cli_fail_kinds.rs` 钉的是形状而不是条数：FAIL 行必须以 `（档位）` 收尾、且至少一条 `下一步 1.`；
  登记 8 条变异（本机复跑 8/8 全抓、存活 0）。
- MCP 工具面的失败也带档位与下一步：`McpFail` 有 `mcp_bad_args` / `mcp_unknown_tool` / `mcp_path_missing` /
  `mcp_path_outside_repo` / `mcp_local_io` / `mcp_techmap_unreadable` / `mcp_witness_shape` 七档，
  库层错误经 `from_error` **原样透传**；`_meta.kind` 与 `_meta.next_steps` 可分支，正文里也带编号命令
  （只看 `content` 的客户端同样能用）。工具面里 `.map_err(|err| err.to_string())` 清零：
  13 处库层错误透传、7 处本地 IO、14 个必填参数统一走 `need()`。
  新测试 `tests/mcp_fail_kinds.rs`（7 条失败形状 + 正例反证），登记 6 条变异，本机 6/6 全抓。
- 旧仓的四道门搬进本仓并改成认"一 crate 在根"的布局：`module_budget.py`（800 行上帝模块棘轮）、
  `test_surface.py`（自测面防空转，递归扫描 `tests/**/*.rs` 子模块）、`docs_hygiene.py`（CHANGELOG 形状 + 盘符路径棘轮）、
  `ci_integrity.py`（workflow ↔ `required-checks.txt` ↔ GitHub 保护规则三方对账）。
  四道门共登记 32 条变异；搬运那轮 gates 面全量 101 条 ⇒ 99 断言抓住 + 2 崩溃抓住、存活 0。
  随后给 `ci_integrity`（+3）与 `repo_triage`（+2）补了认仓的刀，两道面复跑 6/6、8/8 全抓；当前脚本变异登记共 111 条。
- 治理面三件套（PR #3，squash `1ba95c3`）：`scripts/change_policy.py` 改动分级门（L0–L3 + 冻结契约行 +
  台账只防改薄）、`scripts/repo_triage.py` PR 分诊台、CI 并发取消 + 变异门按面并行。
  自测 28/28 与 22/22；两道新门登记 17 条变异，复跑全抓。

- 跨机视图固定 v0：服务端新增只读 `GET /v1/view?ref=NAME`，返回当前 journal 高度/头/Merkle 根与
  ref tip；客户端带 `from_height`/`from_root` 时可附旧前缀→新前缀的 consistency proof。成功 HTTP
  publish/pull 把视图写进 `trit-sync-v1` 的 `view`（含 `pin_before`/`pin_status`），pin 从本地 journal
  最近一条同 `(remote, ref)` 事件派生，不另放可变文件。下一次同步先验 pin：服务端更短报
  `remote_rollback`，同高换根/换头报 `remote_equivocation`，历史变长但证明缺失/复算不过也报
  `remote_equivocation`；预检失败在发 publish / 收对象前中止并落本地 `deny`。新增 `trit-vcs view`
  只读对账（`--json`），publish/pull 支持显式降级 `--no-pin`（只记 `remote`、不记视图）。审计新增
  `sync_view_bad`/`sync_view_rollback`，拒绝视图出现在中央/本地事件、`view.tip` 与 `commit` 不一致、
  非法 `remote`、同 remote/ref 高度倒退或同高换根。该 pin 只覆盖单客户端见过的历史，跨客户端分裂
  视图仍需签名检查点/gossip/共享锚（未做）。

- 服务端签名视图 v1：`serve --view-key FILE` 用 Ed25519 对 `trit-view-v1` 签名，域分离覆盖
  ref/高度/头/Merkle 根/tip（`trit-view-sig-v1`）；响应新增 `signature`（key_id/public_key/签名）。
  客户端每次复算签名并写进 pin；已签名 pin 遇到无签名服务端报 `remote_view_unsigned`，换钥报
  `remote_signer_changed`，预检失败在发 publish / 收对象前中止并落 `deny`。审计复验签名与签名者
  连续性；`view --expect-view-key` 可从仓外固定指纹。签名只证明持钥者确认该视图，首次仍是 TOFU，
  不是可信时间戳/透明日志。

### Changed
- `CI` 的改动分级只在 PR 上执行；`push → main` 不再拿没有 PR 标签的事件重新判 L3，避免已人工批准的契约改动在合并后被重复判红。
- `trit-core` / `trit-orch` 的 git pin 从拆库提交 `2400fb9d` 显式抬到 `79542df8`（改 pin 单独一笔，不跟 main 漂）。
  取的是**升 MSRV 1.89 之前最后一笔 main**（`fc8fb6ea` 的父）：收进 `#440` 的 6 项底层安全修复
  （YARA 死循环 / pool UAF / `from_i8_unchecked` 健全性 / 同步越界 / 攻击链 DoS）、`#488` 的 5-trit 打包下沉、`#615` 的 data 面，
  同时把工具链地板留在 1.88（`cargo +1.88.0 test --workspace --locked` 全绿）。
  `trit-orch` 因此多一个 `trit-ops` 依赖；本仓 `src/` / `tests/` 零改动，194 条测试与四道门本地全绿。
- `ci_integrity.py` 不再把默认仓写死成 `bfxh/trit`：搬仓后它拿别人仓的保护规则比对完照样打印"通过"，
  这是最坏的一种绿（判据跑在错对象上）。现在认不出 origin、或读不到保护 ⇒ rc=2 出声；
  认仓只留 `repo_triage.py` 一份实现，`--self-test` 从 14 条涨到 27 条；顺带收掉 `repo_from_url`
  里两道斜杠兜底（留一道 —— 留两道时另一道就是杀不死的等价变异，实测 SURVIVED 过）。
- 变异门目标采集从 workflow 内联抽成 `scripts/mutation_targets.sh`，并加"改了库面却零目标 ⇒ 判红"的防空跑一步。

## [0.12.0] - 2026-11-06

### Added
- 从单体仓 `bfxh/trit` 的 `crates/trit-vcs` 用 `git subtree split` 带 12 笔历史迁出为独立仓；
  `trit-core` / `trit-orch` 按 rev `2400fb9` git pin，不复制。
- 判决带命令扩到六张面（PR #2，squash `2bd67e2`）：`StoreError` 6 / `BundleError` 7 / `WorktreeError` 4 /
  `CentralError` 3 / `GitError` 6 / `MergeError` 2 各给 kind 与可执行下一步；`Remediable` + `explain_any`
  统一出口；CLI 22 处 typed 的裸 `fail(err.to_string())` 接上。登记 113 条变异，本地全量复跑
  断言抓住 112 + 声明死循环 1、存活 0。
- `crates/trit-vcs/README.md`（迁出后即本仓 README）：逐维度认账 —— 存储三形状 1.06×/2.29×/1.02× **认输**，
  部分拉取 5.05%、重复拉 0 B、伪冲突 0、预检 4.8 ms 写盘 0 对象，并列出六条"明确没做的"。

## [0.12.0-before-split] - 2026-11-01 … 2026-11-05

在 `bfxh/trit` 里落地的部分：M1 内容寻址 + CDC + 哈希链 + 认领门（#269）、status stat 缓存 + Intent（#275）、
witness v0（#273）、M3 传输 v0（#277）、M4 合并 v0（#280）、M5 查询 v0（#282）、M6 Git 双向桥 v0（#284）、
MCP 工具面 v0（#286）、稀疏检出 + 范围内 status（#288）、中央仓 + 按需物化（#292）、写前预检（#295）。
完整历史随迁出保留在本仓 git log 里。
