// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package libclash;

public final class LogSubscription implements AutoCloseable {
  private final LogcatInterface callback;
  private volatile boolean closed;

  LogSubscription(LogcatInterface callback) {
    this.callback = callback;
  }

  void deliver(String message) {
    if (closed) return;
    try {
      if (!callback.received(message)) close();
    } catch (RuntimeException e) {
      close();
    }
  }

  @Override
  public void close() {
    closed = true;
    Libclash.removeLog(this);
  }
}
