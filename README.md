# NEX11 Auth

NEX11 各專案共用的中央身分驗證服務（FastAPI + JWT），負責帳號與 token 簽發、OAuth 2.1 授權伺服器，並提供遠端 MCP 端點，讓 AI 用戶端能在範圍受限且可稽核的權限下操作使用者資料。

## 核心功能

- **帳號與 JWT 登入** — 供 [NexAlarm](https://github.com/yh11011/NexAlarm)、[nex11-study](https://github.com/yh11011/nex11-study)、[nex11-ai-manager](https://github.com/yh11011/nex11-ai-manager) 等專案共用的使用者身分（`main.py`、`jwt_utils.py`）。
- **OAuth 2.1 授權伺服器** — 支援 PKCE（S256）、1 小時資源綁定 access token、輪替式 refresh token、撤銷與 discovery 中繼資料（`oauth_routes.py`）。
- **遠端 MCP 伺服器** — 以官方 MCP SDK 建立無狀態 Streamable HTTP；每次操作皆檢查 scope 與權益（`mcp_remote.py`）。
- **AI → 裝置指令投遞** — 帳號範圍的裝置註冊、不可變操作快照、逐裝置回執與冪等鍵；推播僅為同步提示，絕非排程成功證明（`ai_delivery.py`）。
- **發布版本中繼資料** — 公開更新端點，自動過濾 draft 與無效資產（`app_updates.py`）。
- **資源層隔離** — 鬧鐘與學習筆記各有獨立 resource／scope；服務對服務 token 內省僅接受 loopback 搭配短效簽章證明。

## 設計重點

| 議題 | 做法 |
| --- | --- |
| AI 權限邊界 | 依資源切分 scoped token；所有寫入於伺服器端驗證並以 idempotency key 去重 |
| 資料完整性 | 序列化 SQLite 交易；不可變快照；被取代（superseded）的操作絕不算成功 |
| 向後相容 | 採用加法式 migration；舊用戶端不會收到無法表達的新資料 |
| 機密保護 | 金鑰、資料庫與 `.env` 永不進 Git（僅保留 `.env.example`） |

## 開發與測試

```sh
python -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env   # 填入自己的機密設定
.venv/bin/uvicorn main:app --port 615
.venv/bin/python -m pytest tests -q
```

測試使用隔離資料庫與 mocked 推播投遞，絕不觸碰正式資料。

## 相關文件

- [MCP.md](MCP.md) — MCP／OAuth 設計、部署與驗證細節
- [PROJECT_MAP.md](PROJECT_MAP.md) — 各功能對應入口檔案
- [AGENTS.md](AGENTS.md) — 本儲存庫的 AI 開發規範

## AI 輔助開發

本專案在書面工程規範（`AGENTS.md`、`PROJECT_MAP.md`）約束下，與 AI 開發代理（Codex、Antigravity）協作完成：擁有者定義需求、相容性與資安底線；代理負責實作；所有變更透過隔離回歸測試驗證。
