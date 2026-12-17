# Runtime notices

The binary packager includes these upstream runtime license texts, Cargo
dependency notices from the locked source packages, and the Rust toolchain's
standard-library copyright document and license directory. Cargo build
dependencies are included conservatively in the notice inventory.

The package workflow uses Rust 1.100.0 with LLVM 23.1.5. The Rust platform-support
table lists musl 1.2.5 for `x86_64-unknown-linux-musl`. Review these texts when
changing the release toolchain or the static runtime configuration.

- `musl-COPYRIGHT`: [musl v1.2.5 copyright](https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT?h=v1.2.5).
- `llvm-LICENSE.txt`: [LLVM compiler-rt 23.1.5 license](https://github.com/llvm/llvm-project/blob/llvmorg-23.1.5/compiler-rt/LICENSE.TXT).
- [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html).

These files retain their upstream license terms. The top-level Flowveil license
does not replace third-party licenses. The bundled SQLite disclaimer is copied
from `libsqlite3-sys`'s SQLite source during packaging, alongside its Rust binding
license; SQLCipher is not enabled.

## Dashboard charts

The [offline chart bundle](../apps/flowveil-cli/src/report/echarts.min.js)
includes Apache ECharts 6.1.0, zrender 6.1.0, and tslib 2.3.0. Its header
preserves the ECharts notice and license, the d3 license for the included
subcomponents, and the zrender and tslib license texts. These notices also
travel with the embedded JavaScript in each generated HTML file. The
[build script](../tools/charts/build.mjs) selects the chart modules.
