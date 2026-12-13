example_deps = [localauth_dep]
if platform == 'windows'
  example_deps += [cpp.find_library('ws2_32'), cpp.find_library('shell32')]
endif

example_server = executable('localauth-server', 'server.cpp', dependencies: example_deps)
example_client = executable('localauth-client', 'client.cpp', dependencies: example_deps)

if get_option('tests')
  python = find_program('python3', 'python')
  test('examples', python,
    args: [files('test_examples.py'), example_server, example_client],
    timeout: 60)
endif

if platform == 'linux'
  preload = shared_library('localauth-connect', 'preload.cpp',
    dependencies: example_deps + [cpp.find_library('dl')],
    gnu_symbol_visibility: 'hidden')
  wrapper = executable('localauth-connect', 'connect.cpp', dependencies: example_deps)
  if get_option('tests')
    test('connect', python, args: [files('test_connect.py'), wrapper, example_server],
      depends: preload, timeout: 30)
  endif
endif
