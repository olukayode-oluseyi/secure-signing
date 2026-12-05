/** JS-only unit tests. The native module is replaced by an in-memory fake that
 * mirrors the native contract (see src/__tests__/fakeNative.ts). These tests do
 * NOT exercise secure hardware; see docs/TESTING.md for device tiers. */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  roots: ['<rootDir>/src', '<rootDir>/plugin/src'],
  testMatch: ['**/__tests__/**/*.test.ts'],
};
