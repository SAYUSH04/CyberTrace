export function formatTime(iso: string): string {
  // Show UTC so times match the logs exactly.
  return iso.replace('T', ' ').replace(/\.\d+/, '').replace('+00:00', 'Z')
}

export const ACTION_LABELS: Record<string, string> = {
  block_ip: 'Block IP',
  disable_account: 'Disable account',
  isolate_host: 'Isolate host',
  escalate_to_analyst: 'Escalate to analyst',
  no_action: 'No action',
}
