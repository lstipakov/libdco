project('libdco', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

cc = meson.get_compiler('c')
is_windows = host_machine.system() == 'windows'

inc = include_directories('include', 'src')

if is_windows
    # Windows, with MSVC or mingw-w64: two backends, each a static library
    # whose public names are renamed after libdco.def; src/front_win.c picks
    # one per process (LIBDCO_BACKEND).  ovpn-dco-win does the data plane in
    # the driver; udco does it here, over the driver's packet mode, with
    # libcrypto.  src/win/ovpn-dco.h is the driver's uapi header (MIT, see
    # src/win/COPYRIGHT.MIT).  src/win/libdco.def lists the exports: MSVC
    # exports nothing unmarked.
    c_args   = ['-D_WIN32_WINNT=0x0A00', '-DWIN32_LEAN_AND_MEAN']
    deps     = [cc.find_library('ws2_32'), cc.find_library('setupapi'),
                cc.find_library('cfgmgr32'), cc.find_library('iphlpapi'),
                dependency('libcrypto')]

    dwin_args = []
    uw_args   = ['-DLIBDCO_USERSPACE_ONLY', '-D_CRT_SECURE_NO_WARNINGS']
    foreach l : import('fs').read('src/win/libdco.def').split('\n')
        f = l.strip()
        if f.startswith('ldco_')
            dwin_args += '-D@0@=dwin_@0@'.format(f)
            uw_args   += '-D@0@=uw_@0@'.format(f)
        endif
    endforeach

    dwin = static_library('dco-win',
      sources             : ['src/dco_win.c'],
      include_directories : inc,
      c_args              : c_args + dwin_args,
      dependencies        : deps)
    udco = static_library('dco-udco',
      sources             : ['src/udco.c', 'src/socket.c',
                             'src/dco_userspace_only.c', 'src/udco_udp.c',
                             'src/udco_udp_win.c',
                             'src/udco_win.c', 'src/socket_win.c',
                             'src/udco_tun_win.c'],
      include_directories : inc,
      c_args              : c_args + uw_args,
      dependencies        : deps)

    sources  = ['src/front_win.c']
    lib_args = {'vs_module_defs' : 'src/win/libdco.def',
                'link_with'      : [dwin, udco]}
else
    libnl      = dependency('libnl-3.0',      required : true)
    libnl_genl = dependency('libnl-genl-3.0', required : true)

    # Crypto backend for the userspace data plane (udco.c): OpenSSL's
    # libcrypto by default, or wolfSSL's OpenSSL compat layer via
    # -Dcrypto=wolfssl (same convention as uvpn).
    c_args = []
    if get_option('crypto') == 'wolfssl'
        wolfssl = dependency('wolfssl')
        wolfssl_incdir = wolfssl.get_variable(pkgconfig : 'includedir') / 'wolfssl'
        crypto_deps = [wolfssl]
        c_args += ['-include', 'wolfssl/options.h', '-I' + wolfssl_incdir]
    else
        crypto_deps = [dependency('libcrypto', required : true)]
    endif

    sources = ['src/dco.c', 'src/udco.c', 'src/socket.c', 'src/udco_udp.c',
               'src/udco_udp_linux.c', 'src/udco_linux.c',
               'src/socket_linux.c']
    deps     = [libnl, libnl_genl] + crypto_deps
    # export the API only, not socket.c's or udco's internals
    lib_args = {'link_args'    : ['-Wl,--version-script=' +
                                  meson.current_source_dir() / 'src/libdco.map'],
                'link_depends' : 'src/libdco.map'}
endif

libdco = library('dco',
  sources             : sources,
  include_directories : inc,
  c_args              : c_args,
  dependencies        : deps,
  version             : meson.project_version(),
  soversion           : '0',
  install             : true,
  kwargs              : lib_args)

install_headers('include/libdco.h')

pkg = import('pkgconfig')
pkg.generate(libdco,
  name        : 'libdco',
  filebase    : 'libdco',
  description : 'OpenVPN-compatible data channel offload: Linux ovpn, userspace or ovpn-dco-win',
  version     : meson.project_version())

# Unit tests: `meson test -C build`.  They run the userspace backend without a
# tun device, so they need no privileges.
# On Windows the smoke test needs the ovpn-dco-win driver and skips without it.
if is_windows
    test_win = executable('test-win',
      sources             : ['tests/test_win.c'],
      include_directories : inc,
      c_args              : c_args,
      link_with           : libdco,
      dependencies        : deps,
      build_by_default    : false)
    test('win', test_win, timeout : 60)
    test_udco_tun = executable('test-udco-tun',
      sources             : ['tests/test_udco_tun.c'],
      include_directories : inc,
      c_args              : c_args,
      build_by_default    : false)
    test('udco-tun', test_udco_tun)
    test_udco_udp = executable('test-udco-udp',
      sources             : ['tests/test_udco_udp.c', 'src/udco_udp.c',
                             'src/udco_udp_win.c'],
      include_directories : inc,
      c_args              : c_args + ['-D_CRT_SECURE_NO_WARNINGS'],
      dependencies        : deps,
      build_by_default    : false)
    test('udco-udp', test_udco_udp)
    test_udco_tcp = executable('test-udco-tcp',
      sources             : ['tests/test_udco_tcp.c'],
      include_directories : inc,
      c_args              : c_args + ['-D_CRT_SECURE_NO_WARNINGS'],
      link_with           : libdco,
      dependencies        : deps,
      build_by_default    : false)
    test('udco-tcp', test_udco_tcp, env : ['LIBDCO_BACKEND=userspace'])
else
    test_sockets = executable('test-sockets',
      sources             : ['tests/test_sockets.c'],
      include_directories : inc,
      link_with           : libdco,
      build_by_default    : false)
    test('sockets', test_sockets, timeout : 60)
    test_udco_udp = executable('test-udco-udp',
      sources             : ['tests/test_udco_udp.c', 'src/udco_udp.c',
                             'src/udco_udp_linux.c'],
      include_directories : inc,
      build_by_default    : false)
    test('udco-udp', test_udco_udp)
endif

# Optional: a minimal example / smoke-test binary (not installed)
if get_option('examples')
  executable('dco-version',
    sources             : ['examples/dco_version.c'],
    include_directories : inc,
    link_with           : libdco,
    dependencies        : deps)
endif
