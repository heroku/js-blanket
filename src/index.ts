// Core exports
export { Scrubber } from './core/scrubber.js';
export type {
  ScrubConfig,
  ScrubResult,
  ScrubTextOptions,
  ScrubTextResult,
  TextRule,
} from './core/types.js';
export {
  HEROKU_FIELDS,
  GDPR_FIELDS,
  PCI_FIELDS,
  isSensitiveName,
} from './core/presets.js';
export {
  CREDENTIAL_PATTERNS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
  URL_RULE,
  createNameValueRule,
  createKnownValuesRule,
  createLocalPathRule,
} from './core/patterns.js';
export type {
  KnownValuesRuleOptions,
  LocalPathRuleOptions,
  NameValueRuleOptions,
} from './core/patterns.js';

// Logging adapter
export { createRedactor } from './adapters/logging/generic.js';
