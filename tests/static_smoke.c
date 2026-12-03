#include "cnb_bridge.h"

int main(void) {
  if (cnb_abi() != CNB_ABI_VERSION || trojan_net_abi() != CNB_ABI_VERSION)
    return 1;
  if (cnb_start(NULL, NULL) != -4)
    return 2;
  // A local configuration exercises initialization without connecting anywhere.
  return cnb_start("http://127.0.0.1:9", NULL) == 0 ? 0 : 3;
}
