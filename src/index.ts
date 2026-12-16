// Core exports
export { Scrubber } from './core/scrubber.js';
export type { ScrubConfig, ScrubResult } from './core/types.js';
export { HEROKU_FIELDS, GDPR_FIELDS, PCI_FIELDS } from './core/presets.js';
export {
  CREDENTIAL_PATTERNS,
  HOME_PATH_PATTERNS,
  PII_PATTERNS,
} from './core/patterns.js';

// Logging adapter
export { createRedactor } from './adapters/logging/generic.js';
