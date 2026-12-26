// A cooperative stop signal for work that was already started. This cannot
// authorize a machine or mint a grant. The caller supplies its dedicated
// online verifier, checks every portion and passes signal to cancellable I/O.
export class WorkGuard {
  #verify;
  #now;
  #deadline;
  #abort = new AbortController();
  #timer;
  #schedule;
  #cancel;
  #busy = false;

  constructor(verify, {now = () => performance.now(), schedule = setTimeout, cancel = clearTimeout} = {}) {
    this.#verify = verify;
    this.#now = now;
    this.#schedule = schedule;
    this.#cancel = cancel;
  }

  get signal() { return this.#abort.signal; }

  stop() {
    this.#cancel(this.#timer);
    this.#abort.abort();
    return false;
  }

  #arm(deadline) {
    this.#cancel(this.#timer);
    this.#deadline = deadline;
    this.#timer = this.#schedule(() => this.stop(), Math.max(0, deadline - this.#now()));
  }

  async next() {
    if (this.#busy || this.signal.aborted) return false;
    const start = this.#now();
    if (this.#deadline === undefined) this.#arm(start + 5000);
    if (start >= this.#deadline) return this.stop();
    // An in-flight check cannot extend the previous deadline. The new
    // five-second budget starts before verification, including its latency.
    this.#busy = true;
    const stop = Promise.withResolvers();
    const abort = () => stop.resolve(false);
    this.signal.addEventListener('abort', abort, {once:true});
    try {
      const allowed = await Promise.race([this.#verify(this.signal), stop.promise]);
      const now = this.#now();
      if (allowed !== true || this.signal.aborted || now < start ||
          now >= this.#deadline || now >= start + 5000) return this.stop();
      this.#arm(start + 5000);
      return true;
    } catch { return this.stop(); }
    finally {
      this.signal.removeEventListener('abort', abort);
      this.#busy = false;
    }
  }
}
