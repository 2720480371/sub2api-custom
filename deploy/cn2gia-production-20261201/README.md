# Fire 固定二进制正式接线交付（revision6）

**2026-11-29 现状：生产已升级至 `0.2.26-custom.1`。** 当前程序、独立升级校验、数据库迁移和恢复点见 [升级回执](../upgrades/20261129-v0.2.26-custom.1/升级回执.md)。本目录脚本与模板已对齐 `v0.2.26-custom.1` 目标二进制哈希（`4d0b393da1c38de724622853bec7081938e5138c8d99418eb50de4216a3ffbdc`），并兼容 `20d86805`（424）与 `1e1a48f7`（433）两条迁移基线；以下正文保留首次迁移接线约定作为背景参考。

用户已经授权“确认无误后执行迁移上线”，不再重复问一般上线权限。当前06已启动在线物理预同步，Fire PG18副本处于recovery、无应用入口、未晋升；00尚未freeze。本轮仅交正式单位、配置物化器和本地预检查；不构建、不新增演练、不启动正式服务、不停止现有合成Fire/mock、不接真实库或发请求。

## 固定制品与独立正式服务

- 当前生产目标版本为 `v0.2.26-custom.1`（历史迁移基线 commit `20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0` / `0.2.25-custom.1`，升级基线 commit `1e1a48f7d6990bdc0398085e39c2f186582dac08` / 433 迁移）。
- 直接复用 `/opt/cn2gia-migration/02/artifacts/sub2api`，当前 SHA256 与 `source-alignment.json` 中 `authority.production_binary_sha256` 一致：`4d0b393da1c38de724622853bec7081938e5138c8d99418eb50de4216a3ffbdc`（历史 `v0.2.25-custom.1` 二进制为 `25854d349fa22793ec95e3ea1c0b915dad01742e3ce232e3e36efd1541164722`）；不换包、不重建。
- 正式单位候选 `/opt/cn2gia-migration/02/production/cn2gia-fire.service`，正式服务名`cn2gia-fire.service`、User/Group=`cn2-fire`、监听127.0.0.1:8081。00安装单位；不覆盖或继承`cn2gia-fire-candidate.service`，不加Conflicts以免安装/失败预检查提前停掉仍被依赖的合成端。
- 正式EnvironmentFile仅`02/private/production.env`。应用配置通过systemd LoadCredential从`02/private/production-config.yaml`映射至`/run/credentials/cn2gia-fire.service/fire-config`，避免放宽root0700私密目录，既保留源YAML又允许应用读。
- 数据`02/production/data`、临时目录`02/production/tmp`由06/00在最终数据接管时创建/授cn2-fire；写权限仅这两目录。不会自动创建空生产data冒充恢复。日志明确在data/logs/sub2api.log及journal。
- 正式unit不带synthetic `IPAddressDeny=any/Allow=localhost`，因此能按原URL策略访问真实上游/SMTP/OAuth等。仍保留最小用户/无能力、只读系统/保护内核、AF限制，绝不为Fire改Nginx、DNS或防火墙。
- 预算与共置防线仍须00确认：已移除 `GOMEMLIMIT`/`GOMAXPROCS`，`MemoryHigh=infinity`/`MemoryMax=infinity`；保留 `TasksMax=16384` 作为共置 PG18/Redis 的 PID 防线，并在源环境未显式配置 `GATEWAY_REQUEST_BODY_MEMORY_BUDGET_BYTES` 时默认设为 `268435456`（256 MiB），避免无 `MemoryMax` 时自动膨胀至宿主机物理内存 25%。其余上限保持 FD8192、PG16/4、Redis16/2、上游idle128/每host16/max64；00 `resource_budget_approved` 事实门必须明确true。

## 精确06私密交接

完整模板`production/production-06.descriptor.template.json`。06在自己的private目录生成root0600描述符及下列文件，只公布路径/非秘密回执；02通过物化器复制到02/private，06不用越权写02目录。

1. `owner=06,kind=final-production-target,contract_revision=6,candidate_id`与00最终候选相同。
2. `source_inspect_file`：旧实际`/fire-sub2api`完整docker inspect JSON，不是`.env`片段/源码Compose；镜像identity仍1aa17093…，运行程序在最终边界确认为bbfb5b…/20d86805。inspect文件SHA/运行身份复核事实入描述符；不用新读或导出大文件，已有副本仍与实际一致就沿用。绝不能用另一sub2api。
3. `source_config_file`：实际fire_data/config.yaml原字节，私密SHA；task/URL/timeout/h2c等YAML-only值完整保留。06先审查原配置所有引用，除由env明示映射的数据/价格/日志/host外，没有未交接的容器绝对路径、私有CA、proxy/指令模板/插件/credential-worker/renderer socket。若发现原配置确需路径改写，交02做精确候选变更，不能把检查字段直接设true掩盖。
4. `final_dependencies_file`：root0600 JSON，所有值是字符串，只允许 DATABASE_HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE、REDIS_HOST/PORT/USERNAME/PASSWORD/DB/ENABLE_TLS；host必须127.0.0.1，DB名精确`fire_sub2api`、角色非synthetic/rehearsal/超级，版本PG18.6/Redis8.10.2、实际端口由06最终安排（不得臆造沿用15418/16380里仍在的synthetic实例）。角色连接上限至少16，需允许既有正常启动权限、非superuser。密码仅文件内容，不入普通SQL/状态。
5. `final_data_directory=/opt/cn2gia-migration/02/production/data`：06将完整真实fire_data最终状态物化至此，保留config.yaml/.installed、活动pricing JSON/hash、override、secrets/credential-operations.key（若需要）、plugins/模板/pages/相关引用与原文件。目录/需要写的文件属cn2-fire；credential key必须cn2-fire0600，不能按root0600复制后让应用不可读。没有删除原恢复点，也不在02目录导入数据库。
6. 描述符`state_files`是最终相对路径→SHA表，至少config.yaml、.installed、model_pricing.json、model_pricing.sha256；若有override/credential key也列入。活动价格JSON必须与sidecar内容吻合。源config在data与供LoadCredential的私密副本保持同字节。
7. 原密钥由完整inspect/env、源config与真实DB共同保留：JWT_SECRET（允许原值为空但持久security_secrets必须存在）、TOTP_ENCRYPTION_KEY必须原值非空、PAYMENT_RESUME_SIGNING_KEY（若使用）及相关settings/密文，不能由02新生成。`secret_session_continuity_verified/jwt_bootstrap_secret_preserved/totp_key_matches_source/payment_resume_key_preserved`只在实际核对后填true；不存在独立PAYMENT_RESUME_KEY时true含义是已确认原缺省/既有fallback不变，不是捏造存在。
8. Redis使用最终真实状态，保留refresh_token/session/TOTP/passkey、quota dirty/inflight、concurrency、outbox消费水位与绝对TTL，不复活已过期键；独立synthetic空DB0不能当生产。`redis_state_and_absolute_ttl_verified`及账务队列收尾事实绑定final_boundary_id。
9. migration_review：支持 `20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0`（424）与 `1e1a48f7d6990bdc0398085e39c2f186582dac08`（433）两条允许迁移基线，要求 `exact_matches == source_count`、0 missing/mismatch，14extra历史记录原样保留；Atlas表已存在且非空、元数据身份保留；启动角色权限及security_secrets持久化路径已审。正常InitEnt仍会CREATE TABLE IF NOT EXISTS/Atlas检查/校验全部源码，`SKIP_SETUP=true`仅跳setup；没有skip迁移开关。本轮不向真实库启动试写。
10. `task_settings_preserved=true`表示恢复真实settings和计划/QQ/订阅/同步开关，不把synthetic关闭14项SQL或合规fixture套过去。原账号池/credentials/extra/分组/定价/usage/dedup+archive/idempotency及管理员确认必须完整；210/227最终补丁仍只由06实施，关联Fire真实key4/group4和key6/group5保持，合成key1不能晋升。
11. 只有00正式freeze及最终追平后，06将`final_data_ready,source_fire_stopped,fire_billing_queues_reconciled,source_identity_at_final_boundary_verified`等填真实值，并给同一个final_boundary_id。在线预同步时全部保持false；“备份完成/slot追平/有副本”不等于旧写者已停。

## 配置物化规则与原任务/价格语义

`production/configure-production.py --descriptor-file <06私密描述符>`只处理本地文件，不启动任何应用、不调用DB/Redis/HTTP。对旧容器完整Config.Env逐项继承、源YAML字节不变；固定例外只包含host8081/代理信任、DB/Redis接线、DATA/CONFIG/TMP/log/旧fallback/override映射、有限资源预算、SKIP_SETUP=true/AUTO_SETUP=false与宿主机PATH。

不会从旧`promotion.env.example`或candidate YAML拼生产：59项公开线索不等于完整环境。保持原RUN_MODE=standard、h2c、stream/timeout、模型、上游重试/调度、token refresh/ops/cleanup/CN余额/版本/QQ/邮件/计划等真实值。原未设的键继续源码/原YAML默认，**不会继承合成worker4/queue512、timeout10s/stream30s/5s、token_refresh=false等**。因此实际运行会恢复真实外部副作用，必须在旧写者停止事实后才启动。

源URL allowlist策略也保留：本轮不借迁移把旧allowlist=false静默改成新域名白名单；此前晋升审阅模板中的策略变更没有当作已批准业务变更。源实际策略及最终新账号origin由00/06在最终配置审阅；需要收窄时另做可审阅精确变更，不能降低未知兼容性。应用bind仍loopback，可信反代仅127/::1。

旧fallback固定保留e092d8fe3fb6abd66ecdc1da5ac1c094d9aaadd07a8d3df752dc5f7d09997812，它在正常活动目录加载也会补齐fallback-only模型。PRICING_DATA_DIR明确指向真实data；活动JSON/sidecar/override从06最终状态来，不使用合成fallback重建。远程pricing开关沿用源完整env/YAML；若源未显式配置则默认remote/hash可能在启动后立即检查并更新，这是**现有任务语义**，不假装已固定价格。00在pricing_and_config_reviewed前需决定是否按原语义恢复更新；若要临时固定价必须由00明确批准精确override并重新封印配置，不能默默停原任务。启动前最终价格SHA要求对齐，启动后按原更新变化属于正常写入，不能用旧初始SHA永久限制生产。

唯一明确移除环境项是 `GOMEMLIMIT`/`GOMAXPROCS`（解除迁移期运行时预算）、`SSL_CERT_FILE`/`SSL_CERT_DIR`（不带合成CA，若源有正式私有CA需另交），`SUB2API_UPDATER_SOCKET`/`TOKEN`（新宿主机不部署旧Docker updater socket，也不调用旧updater；不影响原自动业务计划）。其余支付/认证/上游OAuth配置全部原样保留，变更名字清单只写private seal，不输出值。

物化器拒绝覆写已有production.env/config/descriptor/seal；只运行一次在最终事实齐备的候选上。06若更新最终边界或00改变配置，先集中审核，再由02归档旧私密件并重新物化/封印，不能直接编辑production.env绕过seal。私密目录不放宽；systemd用LoadCredential读配置。

## 00启动事实门与精确启停顺序

`production/production-release.template.json`是false模板，00将真实完成事实写到`02/private/production-release.json`（root0600）；owner00/start_authorized=true、同candidate_id/revision6/binary/final_boundary_id、production_seal_sha256精确匹配。字段不是再次用户审批，是执行条件的回执。

事实必须包括旧选中writer停止、旧Fire停止、旧主站对旧Docker Fire的调用已安静或定向唯一新权威、最终数据ready、账务和会话对齐、schema启动审过、任务唯一writer、价格和配置审过、资源预算批准、外联批准、回调唯一权威。未满足任一项，preflight只读失败，绝不回退synthetic/旧DSN。

1. 00/06先完成可续传预同步方案、备份覆盖/空间和短最终写屏障，不由02修改复制或源端。freeze前新正式Fire不能试启动；它的后台会立即访问真实账号/计划。
2. 旧Docker Fire仍供旧主站使用。先统一停止新写准入、等HTTP/SSE/WS及后台账务真实收尾，再在00指令下停止旧Fire；不能先关Fire让旧Docker主站断供。现行Fire native HTTP停机等待仅5s，systemd无限等待不会延长旧native期限；在途必须先结束。
3. 06同边界对齐PG/Redis/files/价格/keys/会话/幂等和210/227新库渠道补丁，交真实final_data_ready/source_fire_stopped/final_boundary_id。旧共享PG/Docker/留旧sub2api不停止。
4. 02物化production.env/config/seal，不运行应用；00核对seal SHA并填release事实。00安装正式cn2gia-fire.service，候选服务继续到依赖解除；安装本身不start/enable。
5. 00确认01/06等不再依赖合成8081/18082后，正常停cn2gia-fire-candidate（旧合成排空工具不用于正式服务），释放8081；本轮不执行。mock是否保留由00协调，不把它用于正式上游。
6. 00启动cn2gia-fire.service。ExecStartPre仅读文件/SHA/env及本机candidate是否inactive，不连接旧/新数据库、不开新端口、不发业务请求、不填true事实。通过后应用才首次连最终数据并执行正常InitEnt/原后台。
7. 沿最终实际入口做用户授权内最小核实，随后00解除选中入口，旧域名缓存按唯一权威方案处理。新端已有写入不能直接重启旧Fire/旧钱包回退。

首次迁移阶段Restart=no、没有投产标记时严格校验06最终初始state_files SHA。00首次正常验收后只写一个root0600的`02/private/production-activated.json`（模板production-activated.template.json），绑定同candidate/revision/binary/seal/final_boundary，first_validation_completed=true及真实accepted_at；不得在正式数据到达/首次验收前填。已有该标记的正常重启继续验证binary/env/config/原加密key/最终目标及事实绑定，跳过pricing/override等正常可变state的初始SHA；原始恢复SHA留在06描述符证据，不要求06重新封印每次价格更新。00可随后安装唯一允许的restart-after-acceptance.conf到`/etc/systemd/system/cn2gia-fire.service.d/restart-after-acceptance.conf`，仅Restart=on-failure/RestartSec=5s；preflight只在投产标记有效时接受这个root-owned、不可group/other写的精确drop-in，其余隐藏override拒绝。基础unit/SHA不改。本轮只交模板与文件，不创建投产标记、不安装drop-in、不运行首次验收。

## 本轮完成范围

提交正式单位/物化器/preflight/06描述符与00事实模板和文件SHA。只做语法/静态单位检查，不执行preflight的成功路径、不物化实际production.env、不连真实库、不新增演练、不更改共享systemd/Nginx/系统/旧生产。实际候选路径和哈希见`正式配置候选清单-r6.json`，00自行执行单位安装。当前installed候选仍synthetic，不能声称正式配置已加载。

