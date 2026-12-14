// Stable, full date and 24-hour time, independent of server/browser locale.
const kst = new Intl.DateTimeFormat('sv-SE', {
  timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});

export function formatKst(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value) || Number.isNaN(new Date(value).getTime())) return '기록 없음';
  return kst.format(value);
}
