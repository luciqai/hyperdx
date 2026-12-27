---
'@hyperdx/api': patch
---

fix: `POST` and `DELETE /api/v2/alerts/:id/silenced` require the `alerts: manage` permission, like the other mutating alert routes
