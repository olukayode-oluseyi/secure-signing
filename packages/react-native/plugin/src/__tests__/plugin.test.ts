import { AndroidConfig } from '@expo/config-plugins';

import { ANDROID_PERMISSIONS, applyFaceIdUsage, DEFAULT_FACE_ID_USAGE } from '../index';

describe('config plugin', () => {
  it('sets a default Face ID usage description', () => {
    expect(applyFaceIdUsage({}).NSFaceIDUsageDescription).toBe(DEFAULT_FACE_ID_USAGE);
  });

  it('uses an explicit string over an existing value', () => {
    const out = applyFaceIdUsage({ NSFaceIDUsageDescription: 'old' }, { faceIDPermission: 'Confirm sensitive actions' });
    expect(out.NSFaceIDUsageDescription).toBe('Confirm sensitive actions');
  });

  it('keeps an existing value when none is passed', () => {
    expect(applyFaceIdUsage({ NSFaceIDUsageDescription: 'mine' }).NSFaceIDUsageDescription).toBe('mine');
  });

  it('can leave the plist untouched', () => {
    expect(applyFaceIdUsage({}, { faceIDPermission: false })).toEqual({});
  });

  it('rejects empty strings', () => {
    expect(() => applyFaceIdUsage({}, { faceIDPermission: '  ' })).toThrow(/non-empty/);
  });

  it('is idempotent', () => {
    const once = applyFaceIdUsage({}, { faceIDPermission: 'x' });
    expect(applyFaceIdUsage(once, { faceIDPermission: 'x' })).toEqual(once);
  });

  it('adds USE_BIOMETRIC exactly once', () => {
    const manifest: AndroidConfig.Manifest.AndroidManifest = { manifest: { $: { 'xmlns:android': '' } } } as never;
    AndroidConfig.Permissions.ensurePermissions(manifest, ANDROID_PERMISSIONS);
    AndroidConfig.Permissions.ensurePermissions(manifest, ANDROID_PERMISSIONS);
    const perms = AndroidConfig.Permissions.getPermissions(manifest);
    expect(perms.filter((p) => p === 'android.permission.USE_BIOMETRIC')).toHaveLength(1);
  });
});
