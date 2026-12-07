'use strict';
const names = require('./features.json');
function createFeatures() {
  const state = Object.fromEntries(names.map(name => [name, false]));
  return {
    names,
    snapshot: () => ({ ...state }),
    set(name, enabled) {
      if (typeof name !== 'string' || !Object.hasOwn(state, name) || typeof enabled !== 'boolean')
        return false;
      state[name] = enabled;
      return true;
    },
    reset() {
      for (const name of names) state[name] = false;
      return { ...state };
    },
  };
}
module.exports = { createFeatures };
