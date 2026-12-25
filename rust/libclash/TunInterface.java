// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package libclash;

public interface TunInterface {
  void markSocket(int fd);

  /** Schedule cleanup asynchronously. Never stop the core on this callback thread. */
  void onTunFailure();

  int querySocketUid(int protocol, String source, String target);
}
