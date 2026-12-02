// CipherVault — C++ port. cvx_main.cpp
// Entry point for the keyring-aware build. Kept separate from main.cpp so the sibling CLI's
// entry point is untouched; build.sh links this one.
#include "cvx_cli.hpp"

int main(int argc, char** argv) {
    return cvx::run_cli(argc, argv);
}
