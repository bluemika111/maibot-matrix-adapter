# Changelog

## 0.1.5

- 修复出站图片/文件发送失败：nio 的 `upload()` 不接受裸 `bytes`，改传 `io.BytesIO` 并带上 `filesize`

## 0.1.4

- 私聊判定改进：`m.direct` 之外，带名字的两人房间按群聊处理，避免误撞主程序的私聊放行策略

## 0.1.3

- 修复首次同步的历史消息被 Host 拒收（`消息网关尚未就绪`）：改为先上报就绪，再开始同步
- 限制 HTTP 超时重试次数（`max_timeouts=3`），地址写错时快速失败，不再无限退避拖住 Runner 启动
- 首次同步只取最近 10 条历史，避免把房间旧消息整批灌入主链

## 0.1.2

- 登录容错：user_id 的服务器名误写成 homeserver 域名（如 `@bot:im.example.com`）时，自动用本地部分重试并给出修正提示
- 登录失败的报错补充排查指引，明确 server_name 与 homeserver 域名可能不同

## 0.1.1

- `_manifest.json` 声明 `plugin_type: "adapter"`，插件在 WebUI 中归类为「适配器」并出现在适配器设置页
- 适配器由主 Supervisor 加载，可正常使用消息网关与账号访问策略

## 0.1.0

- 初始版本：Matrix 双向消息网关（`@MessageGateway(route_type="duplex")`）
- 用户名密码登录，设备 ID 持久化，加密库按设备隔离
- 端到端加密：加密房间收发、加密媒体上传/下载解密
- 入站映射：文本、图片、文件、语音、回复、@ 提及、邀请自动加入
- 出站映射：文本、图片、文件、回复、@ 提及、转发拍平
- 群聊/私聊区分与私聊房间自动创建
- 房间号归一化（兼容不带 `:server` 的服务器）
- Windows 存储路径补丁（nio 默认数据库名含 `:` 会触发 WinError 123）
- 无法解密的加密消息自动 `request_room_key` 补取密钥
- pydantic 嵌套配置模型显式 `model_rebuild()`
