#include "cnb_bridge.h"

int main(void) {
  if (cnb_abi() != CNB_ABI_VERSION || trojan_net_abi() != CNB_ABI_VERSION)
    return 1;
  if (cnb_start(NULL, NULL) != -4)
    return 2;
  // Options: invalid ones are refused, a valid one is taken before the start.
  if (cnb_set_option("quic_congestion_control", "reno") != -4 ||
      cnb_set_option("no_such_option", "bbr2") != -4 ||
      cnb_set_option(NULL, "bbr2") != -4 ||
      cnb_set_option("quic_congestion_control", "bbr2") != 0)
    return 4;
  // A local configuration exercises initialization without connecting anywhere.
  if (cnb_start("http://127.0.0.1:9", NULL) != 0)
    return 3;
  // After a successful start options are fixed (ERR_FAILED).
  return cnb_set_option("quic_congestion_control", "cubic") == -2 ? 0 : 5;
}
