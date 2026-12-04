import { describe, expect, it } from 'vitest';
import { deviceReturnUrl } from '../src/device';

describe('device callback URL', () => {
  // Android の intent-filter は android:host を宣言していると authority を要求する。
  // `work.chromoly.rga:/paired` は host が null になり、アプリが起動しない。
  it('uses the authority form so the intent filter matches', () => {
    const url = deviceReturnUrl('abcdefghijklmnop', 'tokenvalue');
    expect(url.startsWith('work.chromoly.rga://paired#')).toBe(true);
    expect(url).not.toContain('rga:/paired');
    expect(url.slice('work.chromoly.rga://paired#'.length)).toBe('abcdefghijklmnop.tokenvalue');
  });
});
