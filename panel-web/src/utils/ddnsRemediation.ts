// Rules use a boolean, history uses SQLite's 0/1. Never echo provider messages.
export function ddnsRemediation(ok: boolean | 0 | 1, message?: string): string {
  if ((ok !== false && ok !== 0) || !message) return ''
  if (/\b403\b|forbidden|permission denied|权限不足|无权限/i.test(message)) {
    return '请检查 DNS 账号是否有目标区域的 DNS 编辑权限。'
  }
  if (/\b401\b|unauthorized|authentication (?:error|failed)|invalid (?:api )?token|鉴权失败|认证失败/i.test(message)) {
    return '请核对 DNS 账号和区域 DNS 编辑权限，凭据失效时请轮换。'
  }
  if (/timed?[\s-]?out|超时/i.test(message)) {
    return '请检查服务器的网络连接和 DNS 服务商接口可用性，再重试。'
  }
  return ''
}
