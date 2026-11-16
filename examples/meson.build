json_dep = dependency('nlohmann_json', version: '>=3.12.0',
  fallback: ['nlohmann_json', 'nlohmann_json_dep'])
example_deps = [localauth_dep, json_dep]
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
