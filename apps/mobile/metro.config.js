// Expo's default Metro config supports pnpm monorepos (SDK 52+): workspace packages are watched automatically.
const { getDefaultConfig } = require('expo/metro-config');
module.exports = getDefaultConfig(__dirname);
