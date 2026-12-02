// CipherVault — C++ port. cvx_cli.hpp
// The keyring-aware CLI (commands beyond the v1 surface in the sibling CLI).
#pragma once

namespace cvx {
int run_cli(int argc, char** argv);
int run_selftest();
}
