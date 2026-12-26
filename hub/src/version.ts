/** The newest agent. Change it together with each release: the release workflow checks that they match. */
export const LATEST = "v0.3.0";

/** True only for a released version that is lower than the newest one. */
export function isOld(version: string | null | undefined): boolean {
  const parts = (v: string) => v.match(/^v(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/)?.slice(1).map(Number);
  const a = parts(version ?? ""), b = parts(LATEST)!;
  if (!a) return false;
  const i = a.findIndex((n, k) => n !== b[k]);
  return i >= 0 && a[i]! < b[i]!;
}
