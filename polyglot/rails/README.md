# CipherVault — Rails host (skeleton)

Generated shell, and **runnable on this machine**: rails 8.1, puma and sqlite3 are
already installed for Ruby 3.4 - no bundle install and no database needed.

    ruby bin/rails server -p 3000     # serves http://127.0.0.1:3000/

    ruby bin/selftest.rb              # boots Rails, prints the shared manifest

## Files

- `config/application.rb` — app class; loads only the two railties it uses
- `config/environment.rb`, `config.ru`, `bin/rails` — boot and CLI entry points
- `config/routes.rb` — one route rendering the shared manifest
- `app/controllers/home_controller.rb` — reads `../../project.json`
- `app/views/home/index.html.erb` — Copper Spice palette via inline CSS

Keeping the manifest as the single source of truth is the point: this controller
reads the same file the PyQt5, C++, Ruby, Rust, Java and C# hosts read.
