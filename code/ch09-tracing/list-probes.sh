#!/bin/sh
# Which of the shop's own top-level functions can a uprobe attach to?
# Rust 1.100 uses v0 mangling: shop_backend::score is
# _RNvCs<hash>_12shop_backend5score.  bpftrace 0.20 does not demangle it.
sudo bpftrace -l 'uprobe:/usr/local/bin/shop-backend:_RNvCs*_12shop_backend*' |
  sed 's/.*shop-backend://'
