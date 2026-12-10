// Suppress structured logger output objects while preserving test runner output
const originalLog = console.log.bind(console);
const originalError = console.error.bind(console);

function shouldSuppress(args) {
  if (args.length === 1 && typeof args[0] === 'object' && args[0] !== null) {
    const msg = args[0];
    const hasStructuredShape =
      Object.prototype.hasOwnProperty.call(msg, 'message') &&
      Object.prototype.hasOwnProperty.call(msg, 'level');
    return hasStructuredShape;
  }
  return false;
}

console.log = (...args) => {
  if (shouldSuppress(args)) return;
  originalLog(...args);
};

console.error = (...args) => {
  if (shouldSuppress(args)) return;
  originalError(...args);
};
