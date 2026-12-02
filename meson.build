project('libfprint-2-tod-1-goodix55a2', ['c', 'cpp'],
  version: '0.1.0',
  license: 'LGPL-2.1-or-later',
  meson_version: '>= 1.0',
  default_options: [
    'c_std=gnu11',
    'cpp_std=c++17',
    'warning_level=2',
    'buildtype=debugoptimized',
    'b_ndebug=false',
  ])

cc = meson.get_compiler('c')
cxx = meson.get_compiler('cpp')

add_project_arguments(cc.get_supported_arguments([
    '-Wno-unused-parameter',
    '-Wno-missing-field-initializers',
    '-Werror=implicit-function-declaration',
    '-Werror=format-security',
    '-D_FORTIFY_SOURCE=2',
    '-fstack-protector-strong',
  ]), language: 'c')
add_project_arguments(cxx.get_supported_arguments([
    '-Wno-unused-parameter',
    '-D_FORTIFY_SOURCE=2',
    '-fstack-protector-strong',
  ]), language: 'cpp')

glib = dependency('glib-2.0', version: '>= 2.68')
gobject = dependency('gobject-2.0')
gio = dependency('gio-2.0')
gmodule = dependency('gmodule-2.0')
gusb = dependency('gusb', version: '>= 0.3.0')
openssl = dependency('openssl', version: '>= 3.0')
fprint = dependency('libfprint-2')
fprint_tod = dependency('libfprint-2-tod-1')

tod_driversdir = fprint_tod.get_variable(pkgconfig: 'tod_driversdir')

# --- OpenCV (SIFT lives in features2d since 4.4) -------------------------
opencv = dependency('opencv4', version: '>= 4.4', required: false)
if not opencv.found()
  opencv_inc = '/usr/include/opencv4'
  cv_libs = []
  cv_ok = cxx.has_header('opencv2/features2d.hpp', args: ['-I' + opencv_inc])
  foreach l : ['opencv_core', 'opencv_imgproc', 'opencv_features2d', 'opencv_flann']
    lib = cxx.find_library(l, required: false)
    cv_ok = cv_ok and lib.found()
    cv_libs += lib
  endforeach
  if cv_ok
    opencv = declare_dependency(
      compile_args: ['-I' + opencv_inc],
      dependencies: cv_libs)
  endif
endif
have_opencv = opencv.found()

# --- Pure protocol / TLS / PSK helpers (no libfprint) --------------------
gxproto = static_library('gxproto',
  ['src/gx_proto.c', 'src/gx_tls.c', 'src/gx_psk.c'],
  dependencies: [glib, openssl],
  pic: true,
  gnu_symbol_visibility: 'hidden')

gxproto_dep = declare_dependency(
  link_with: gxproto,
  include_directories: include_directories('src'),
  dependencies: [glib, openssl])

test_proto = executable('test-gx-proto', 'tests/test_proto.c',
  dependencies: [gxproto_dep])
test('gx-proto', test_proto,
  args: [meson.current_source_dir() / 'tests' / 'fixtures'],
  timeout: 60)

if have_opencv
  gxsigfm = static_library('gxsigfm', 'src/sigfm/sigfm.cpp',
    dependencies: [opencv],
    pic: true,
    gnu_symbol_visibility: 'inlineshidden')

  # TOD module: the loader requires lib*.so in FP_TOD_DRIVERS_DIR
  shared_module('fprint-2-tod-1-goodix55a2',
    'src/goodix55a2.c',
    link_with: [gxproto, gxsigfm],
    dependencies: [glib, gobject, gio, gmodule, gusb, openssl, fprint, fprint_tod, opencv],
    include_directories: include_directories('src'),
    gnu_symbol_visibility: 'hidden',
    link_args: cc.get_supported_link_arguments(['-Wl,-z,relro', '-Wl,-z,now',
                                                '-Wl,--no-undefined']),
    install: true,
    install_dir: tod_driversdir)

  sigfm_eval = executable('gx-sigfm-eval', 'tests/sigfm_eval.cpp',
    link_with: [gxsigfm],
    dependencies: [gxproto_dep, opencv])
  # Optional: check SIGFM against a private capture set (54x176 uint16 .npy:
  # bg_calib, enroll_01..08, genuine_01..10, impostor_01..10).  Not shipped.
  if get_option('m3_dataset') != ''
    test('sigfm-m3-dataset', sigfm_eval,
      args: [get_option('m3_dataset')],
      timeout: 600)
  endif
else
  warning('OpenCV development files not found: only the protocol unit tests ' +
          'will be built.  Install libopencv-dev to build the TOD driver.')
endif

summary({
  'TOD drivers dir': tod_driversdir,
  'OpenCV (SIGFM)': have_opencv,
})
