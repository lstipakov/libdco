project('libdco', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

cc = meson.get_compiler('c')

libnl      = dependency('libnl-3.0',      required : true)
libnl_genl = dependency('libnl-genl-3.0', required : true)

# Crypto backend for the userspace data plane (udco.c): OpenSSL's
# libcrypto by default, or wolfSSL's OpenSSL compat layer via
# -Dcrypto=wolfssl (same convention as uvpn).
crypto_c_args = []
if get_option('crypto') == 'wolfssl'
    wolfssl = dependency('wolfssl')
    wolfssl_incdir = wolfssl.get_variable(pkgconfig : 'includedir') / 'wolfssl'
    crypto_deps = [wolfssl]
    crypto_c_args += ['-include', 'wolfssl/options.h', '-I' + wolfssl_incdir]
else
    crypto_deps = [dependency('libcrypto', required : true)]
endif

# fcntl / socket / etc. are in libc; some distros need -lm for nothing, but
# we don't.  Only add what is actually needed.
deps = [libnl, libnl_genl] + crypto_deps

inc = include_directories('include', 'src')

libdco = library('dco',
  sources             : ['src/dco.c', 'src/udco.c', 'src/socket.c'],
  include_directories : inc,
  c_args              : crypto_c_args,
  dependencies        : deps,
  version             : meson.project_version(),
  soversion           : '0',
  install             : true)

install_headers('include/libdco.h')

pkg = import('pkgconfig')
pkg.generate(libdco,
  name        : 'libdco',
  filebase    : 'libdco',
  description : 'Userspace driver for the Linux ovpn kernel module',
  version     : meson.project_version())

# Unit tests: `meson test -C build`.  They run the userspace backend without a
# tun device, so they need no privileges.
test_sockets = executable('test-sockets',
  sources             : ['tests/test_sockets.c'],
  include_directories : inc,
  link_with           : libdco,
  build_by_default    : false)
test('sockets', test_sockets, timeout : 60)

# Optional: a minimal example / smoke-test binary (not installed)
if get_option('examples')
  executable('dco-version',
    sources             : ['examples/dco_version.c'],
    include_directories : inc,
    link_with           : libdco,
    dependencies        : deps)
endif
