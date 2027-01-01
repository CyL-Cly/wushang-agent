import type { OverviewDiagnostics } from '../api'
import type { Certificate } from '../api/modules'
import { certExpiryInfo } from './certExpiry.ts'
import { orderStatus } from './certRenewal.ts'

type HealthCertificate = Pick<Certificate, 'status' | 'days_left' | 'expires' | 'not_after' | 'last_renew_result'>

// An unavailable list must not produce a first-backup prompt or a healthy status.
export function summarizePanelHealth(
  backups: readonly unknown[] | null,
  certificates: readonly HealthCertificate[] | null,
  now = Date.now() / 1000,
) {
  const backupCount = Array.isArray(backups) ? backups.length : null
  if (!Array.isArray(certificates)) return { backupCount, certs: null }

  const certs = { issued: 0, expiring: 0, expired: 0, failed: 0 }
  for (const cert of certificates) {
    if (cert.status === 'issued') certs.issued++
    if (cert.status === 'failed' || orderStatus(cert.last_renew_result).type === 'error') certs.failed++
    const expiry = certExpiryInfo(cert, now)
    if (expiry.expired) certs.expired++
    else if (cert.status === 'issued' && (expiry.level === 'critical' || expiry.level === 'warning')) certs.expiring++
  }
  return { backupCount, certs }
}

export function panelDiagnostics(data?: OverviewDiagnostics) {
  const valid = (n?: number) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 ? n : null
  return {
    db: valid(data?.db_bytes),
    wal: valid(data?.wal_bytes),
    rss: valid(data?.rss_bytes),
    rows: valid(data?.monitor_rows),
    cooldown: valid(data?.cert_cooldown_count),
  }
}
