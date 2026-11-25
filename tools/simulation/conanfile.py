import conan
import os

class WisunLinuxSimuConan(conan.ConanFile):
    requires = (
        'wisun/[>=2.10, include_prerelease]@silabs',
        'wisun_internal/[>=2.10, include_prerelease]@silabs',
    )

    def generate(self):
        '''
        Custom generator for CMake. Outputs one conan.cmake file which can be
        included by a CMakeLists.txt. Variables <PackageName>_FOUND and
        <PackageName>_DIR are set for each dependency.

        Silabs packages are not yet exposing header paths through standard
        methods compatible with the builtin CMakeDeps generator. CMakeDeps also
        generates multiple files per dependency which is noisy for users and it
        is finally not really designed to access the package root path directly.
        '''
        with open(os.path.join(self.generators_folder, 'conan.cmake'), 'w') as f:
            for dep in self.dependencies.values():
                f.write(f'set({dep.ref.name}_FOUND TRUE)\n')
                f.write(f'set({dep.ref.name}_DIR {dep.package_folder})\n')
