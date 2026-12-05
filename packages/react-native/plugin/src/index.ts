import {
  AndroidConfig,
  ConfigPlugin,
  createRunOncePlugin,
  InfoPlist,
  withInfoPlist,
} from '@expo/config-plugins';

const PACKAGE_NAME = '@secure-signing/react-native';
const PACKAGE_VERSION = '0.1.0';

export const DEFAULT_FACE_ID_USAGE = 'Allow $(PRODUCT_NAME) to use Face ID to approve sensitive transactions.';
export const ANDROID_PERMISSIONS = ['android.permission.USE_BIOMETRIC'];

export type SecureSignerPluginProps = {
  /**
   * iOS NSFaceIDUsageDescription. Required by Apple for any Face ID use.
   * Pass `false` to leave the existing value untouched (e.g. another plugin sets it).
   */
  faceIDPermission?: string | false;
};

/** Pure and idempotent: an explicit string wins; otherwise keep an existing value or set the default. */
export function applyFaceIdUsage(plist: InfoPlist, props: SecureSignerPluginProps = {}): InfoPlist {
  if (props.faceIDPermission === false) return plist;
  const value = props.faceIDPermission ?? plist.NSFaceIDUsageDescription ?? DEFAULT_FACE_ID_USAGE;
  if (typeof value !== 'string' || value.trim() === '') {
    throw new Error(`${PACKAGE_NAME}: faceIDPermission must be a non-empty string`);
  }
  return { ...plist, NSFaceIDUsageDescription: value };
}

const withSecureSigner: ConfigPlugin<SecureSignerPluginProps | void> = (config, props) => {
  const p = props ?? {};
  config = withInfoPlist(config, (c) => {
    c.modResults = applyFaceIdUsage(c.modResults, p);
    return c;
  });
  // The library manifest also declares USE_BIOMETRIC; declaring it in the app keeps it visible and survives manifest merging rules.
  config = AndroidConfig.Permissions.withPermissions(config, ANDROID_PERMISSIONS);
  return config;
};

export default createRunOncePlugin(withSecureSigner, PACKAGE_NAME, PACKAGE_VERSION);
