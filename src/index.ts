// Core exports
export { Scrubber } from './core/scrubber.js';
export type {
  FieldMatcher,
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
} from './core/patterns.js';
export type {
  KnownValueVariant,
  KnownValuesRuleOptions,
  NameValueForm,
  NameValueRuleOptions,
} from './core/patterns.js';

// Logging adapter
export { createRedactor } from './adapters/logging/generic.js';
