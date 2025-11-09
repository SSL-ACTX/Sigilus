(() => {
  'use strict';

  const trapLog = (...args) => console.warn('[🧿 Phantom Trap]', ...args);

  let devtoolsOpen = false;
  let tamperDetected = false;

  const SIGILUS_IDENTIFIER = 'sigilus.js';

  const isTrustedStack = () => {
    try {
      const err = new Error();
      const stack = err.stack || '';
      return stack.includes(SIGILUS_IDENTIFIER);
    } catch {
      return false;
    }
  };

  const checkReloadLoop = () => {
    if (devtoolsOpen || tamperDetected) {
      trapLog('💀 Reloading due to active threat...');
      setTimeout(() => location.reload(), 500);
    }
  };

  const isNative = (fn) =>
    /\{\s*\[native code\]\s*\}/.test(Function.prototype.toString.call(fn));

  const trapIfOverwritten = (obj, prop, name = prop) => {
    try {
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      if (!desc) return;

      const fromTrusted = isTrustedStack();

      if ((desc.get || desc.set) && !fromTrusted) {
        trapLog(`⚠️ Getter/setter on "${name}"`);
        tamperDetected = true;
      } else if (typeof desc.value === 'function' && !isNative(desc.value) && !fromTrusted) {
        trapLog(`⚠️ Tampered function "${name}"`);
        tamperDetected = true;
      }
    } catch (err) {
      trapLog(`Access denied for "${name}"`);
      tamperDetected = true;
    }
  };

  const spoofCheck = () => {
    tamperDetected = false;

    const suspicious = [
      [window, 'outerHeight'],
      [window, 'outerWidth'],
      [window, 'screenX'],
      [window, 'screenY'],
      [console, 'log'],
      [console, 'warn'],
      [console, 'debug'],
      [window, 'Function'],
      [window, 'eval'],
      [Error, 'prepareStackTrace'],
    ];

    for (const [obj, prop] of suspicious) {
      trapIfOverwritten(obj, prop);
    }
  };

  const mutationTrap = () => {
    const handler = {
      set(target, prop, value) {
        if (!isTrustedStack()) {
          trapLog(`⚠️ Mutation: ${String(prop)} on ${target}`);
          tamperDetected = true;
        }
        return Reflect.set(target, prop, value);
      },
      defineProperty(target, prop, desc) {
        if (!isTrustedStack()) {
          trapLog(`⚠️ Redefinition: ${String(prop)}`);
          tamperDetected = true;
        }
        return Reflect.defineProperty(target, prop, desc);
      },
    };

    const defend = (target) => {
      try {
        return new Proxy(target, handler);
      } catch (e) {
        trapLog('Proxy fail:', e);
        return target;
      }
    };

    window.eval = defend(window.eval);
    window.Function = defend(window.Function);
  };

  /** 🧠 DevTools via outerHeight discrepancy + debugger delay **/
  const devtoolsDetector = () => {
    const checkVisually = () => {
      const widthDiff = window.outerWidth - window.innerWidth;
      const heightDiff = window.outerHeight - window.innerHeight;

      return widthDiff > 100 || heightDiff > 100;
    };

    const checkDebuggerDelay = () => {
      const start = performance.now();
      debugger;
      return performance.now() - start > 160;
    };

    const detect = () => {
      const visualOpen = checkVisually();
      const delayOpen = checkDebuggerDelay();

      const previouslyOpen = devtoolsOpen;
      devtoolsOpen = visualOpen || delayOpen;

      if (devtoolsOpen && !previouslyOpen) {
        trapLog('🔥 DevTools opened');
      }

      if (!devtoolsOpen && previouslyOpen) {
        trapLog('🧊 DevTools closed');
      }

      if (devtoolsOpen || tamperDetected) {
        checkReloadLoop();
      }
    };

    setInterval(detect, 3500); // a bit less aggressive
  };

  spoofCheck();
  mutationTrap();
  devtoolsDetector();

  trapLog('🧿 Phantom Trap armed and watching. Try me~ 💅');
})();
