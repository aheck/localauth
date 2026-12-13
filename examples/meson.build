example_deps = [localauth_dep]
if platform == 'windows'
  example_deps += [cpp.find_library('ws2_32'), cpp.find_library('shell32')]
endif

example_server = executable('localauth-server', 'server.cpp', dependencies: example_deps)
example_client = executable('localauth-client', 'client.cpp', dependencies: example_deps)

if get_option('tests')
  python = find_program('python3', 'python')
endif

if platform == 'linux'
  preload = shared_library('localauth-connect', 'preload.cpp',
    dependencies: example_deps + [cpp.find_library('dl')],
    gnu_symbol_visibility: 'hidden')
  wrapper = executable('localauth-connect', 'connect.cpp', dependencies: example_deps)
  accept_preload = shared_library('localauth-accept', 'accept_preload.cpp',
    dependencies: example_deps + [cpp.find_library('dl')],
    gnu_symbol_visibility: 'hidden')
  accept_wrapper = executable('localauth-accept', 'accept.cpp', dependencies: example_deps)
  if get_option('tests')
    test('connect', python, args: [files('test_connect.py'), wrapper, example_server],
      depends: preload, timeout: 30)
    test('accept', python, args: [files('test_accept.py'), accept_wrapper, wrapper],
      depends: [accept_preload, preload], timeout: 40)
  endif
endif

if get_option('http_example')
  httplib = dependency('cpp-httplib', version: '>=0.70.0',
    fallback: ['cpp-httplib', 'cpp_httplib_dep'],
    default_options: ['tls=disabled', 'zlib=disabled', 'brotli=disabled',
                      'zstd=disabled', 'non_blocking_getaddrinfo=disabled'])
  http_server = executable('localauth-http-server', 'http_server.cpp',
    dependencies: example_deps + [httplib])
endif

if get_option('tests')
  example_args = [files('test_examples.py'), example_server, example_client]
  example_test_deps = []
  if get_option('http_example')
    example_args += [http_server]
    if platform == 'linux'
      example_args += [wrapper]
      example_test_deps += [preload]
    endif
  endif
  test('examples', python, args: example_args, depends: example_test_deps, timeout: 60)
endif
