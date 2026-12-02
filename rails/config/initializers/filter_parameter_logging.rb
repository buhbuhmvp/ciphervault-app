# Be sure to restart your server when you modify this file.

# Anything that can carry a master password, an entry password or key material is
# filtered out of the log. Matching is a case-insensitive substring match on the
# parameter key, so `:passw` covers password, master_password,
# password_confirmation, new_password, entry_password, ...
#
# This filters the parameter dump only. The "no password in any log line"
# requirement is completed by the controllers: they never interpolate request
# parameters into a log line or into an audit detail. Proven by
# test/requests/no_password_in_log_test.rb.
Rails.application.config.filter_parameters += [
  :passw, :master_password, :password, :secret, :token, :_key, :crypt, :salt,
  :certificate, :otp, :ssn, :cvv, :cvc
]
