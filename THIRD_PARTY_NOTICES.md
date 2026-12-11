# ShellKrypt Third-Party Notices

Copyright © 2026 Karvulas.

ShellKrypt first-party source code, documentation, and original assets are
licensed under the GNU General Public License, version 3 only
(`GPL-3.0-only`). You may redistribute and/or modify them under the terms of
version 3 of the GNU General Public License as published by the Free Software
Foundation. The complete license text is in [LICENSE](LICENSE).

ShellKrypt is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See the GNU General Public License for more details.

Contributions to ShellKrypt's first-party code and assets are accepted under
the same GPL-3.0-only license. Contributors retain copyright in their work.

The components listed below are owned by their respective copyright holders
and remain subject to their own licenses. Those third-party licenses and
notices are not replaced or restricted by ShellKrypt's license. The copyright
notice above does not claim ownership of third-party or contributor-authored
material.

This inventory records the declared runtime dependencies and the last-reviewed
transitive dependencies. The transitive versions must be rechecked after
restoring dependency updates. Restore or publish output can vary by target
platform. Before every binary distribution, the resolved graph and packaged
assets for that exact target must be audited and all required notices must be
shipped with the distribution.

## Names and logo

The ShellKrypt and Karvulas names and the ShellKrypt logo identify the project
and its origin. The logo artwork remains licensed under GPL-3.0-only. That
copyright license does not grant trademark rights in the names or logo.

You may retain the ShellKrypt name and logo when redistributing unmodified
copies of ShellKrypt, provided you accurately identify the distributor and do
not imply official status or endorsement. You may also use the names and logo
to accurately identify ShellKrypt in reviews, descriptions, and screenshots.

Modified versions, forks, and independent products must be clearly identified
as such and must not be presented as official ShellKrypt releases or as
sponsored or endorsed by Karvulas without authorization. This notice does not
restrict rights under applicable law or change the GPL copyright permissions
to copy, modify, and distribute the code or logo artwork. It does not assert
that any name or logo is a registered trademark.

## Runtime dependencies

### Avalonia family 12.1.6

- Components: Avalonia, Avalonia.Desktop, Avalonia.FreeDesktop,
  Avalonia.FreeDesktop.AtSpi, Avalonia.HarfBuzz, Avalonia.Native,
  Avalonia.Remote.Protocol, Avalonia.Skia, Avalonia.Themes.Fluent,
  Avalonia.Win32, and Avalonia.X11
- Copyright: AvaloniaUI OÜ
- License: MIT
- Source: <https://github.com/AvaloniaUI/Avalonia>

### CommunityToolkit.Mvvm 8.4.2

- Copyright: .NET Foundation and Contributors
- License: MIT
- Source: <https://github.com/CommunityToolkit/dotnet>

### System.Formats.Cbor 11.0.1

- Copyright: .NET Foundation and Contributors
- License: MIT
- Source: <https://github.com/dotnet/runtime/tree/v11.0.1/src/libraries/System.Formats.Cbor>

### BouncyCastle.Cryptography 2.7.0

- Copyright: 2000-2026 The Legion of the Bouncy Castle Inc.
- License: MIT ([upstream license](https://github.com/bcgit/bc-csharp/blob/release-2.7.0/LICENSE.md))
- Bundled component: a modified Bzip2 library licensed under Apache License 2.0.
- Source: <https://github.com/bcgit/bc-csharp/tree/release-2.7.0>

### SkiaSharp 4.159.0 and native assets

- Components: SkiaSharp and platform-specific SkiaSharp.NativeAssets packages
- Copyright: 2015-2016 Xamarin, Inc.; 2017-2018 Microsoft Corporation
- License for the SkiaSharp wrapper and packages: MIT
- Source: <https://github.com/mono/SkiaSharp>
- The native packages incorporate Skia and other third-party material. Their
  package-provided `THIRD-PARTY-NOTICES.txt` is authoritative and must be
  copied verbatim into every distribution that contains those native
  assets.

### SQLCipher 4.21.0

- Source: <https://github.com/sqlcipher/sqlcipher/tree/v4.21.0>
- The Linux build includes the upstream `SQLCipher-LICENSE.md` when it
  bundles the locally supplied SQLCipher library.
- The Android app includes SQLCipher for Android Community Edition and its
  upstream `SQLCipher-Android-LICENSE.txt` in the application assets.
  Source: <https://github.com/sqlcipher/sqlcipher-android/tree/v4.21.0>
- The Android package depends on AndroidX SQLite (Apache-2.0), distributed
  through Microsoft's .NET bindings (MIT).
  Source: <https://www.nuget.org/packages/Xamarin.AndroidX.Sqlite/2.7.0>

### HarfBuzzSharp 8.3.1.3 and native assets

- Components: HarfBuzzSharp and platform-specific
  HarfBuzzSharp.NativeAssets packages
- Copyright: 2015-2016 Xamarin, Inc.; 2017-2018 Microsoft Corporation
- License for the HarfBuzzSharp wrapper and packages: MIT
- Source: <https://github.com/mono/SkiaSharp>
- The native packages incorporate HarfBuzz and other third-party material.
  Their package-provided `THIRD-PARTY-NOTICES.txt` is authoritative and must
  be copied verbatim into every distribution that contains those
  native assets.

### MicroCom.Runtime 0.11.6

- Copyright: 2021 Nikita Tsukanov
- License: MIT
- Source: <https://github.com/kekekeks/MicroCom>

### Tmds.DBus.Protocol 0.94.1

- Copyright: Tom Deseyn
- License: MIT
- Source: <https://github.com/tmds/Tmds.DBus>

### Avalonia ANGLE Windows native assets 2.1.27548.20260419

- Component: Avalonia.Angle.Windows.Natives
- Copyright: 2018 The ANGLE Project Authors
- License: BSD-style three-clause license reproduced below
- Source: <https://github.com/AvaloniaUI/angle>

Copyright 2018 The ANGLE Project Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of TransGaming Inc., Google Inc., 3DLabs Inc. Ltd., nor
   the names of their contributors may be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

### MIT License text

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Bundled assets

### Noto Sans

- Copyright: 2022 The Noto Project Authors
- License: SIL Open Font License 1.1
- Included license: `src/ShellKrypt.Desktop/Resources/Fonts/NotoSans/OFL.txt`
- Source: <https://github.com/notofonts/latin-greek-cyrillic>

### Material Symbols

- Copyright: Google LLC and contributors
- License: Apache License 2.0
- Included license: `src/ShellKrypt.Desktop/Resources/Icons/MaterialSymbols/LICENSE.txt`
- Source: <https://github.com/google/material-design-icons>

## Release packaging requirement

The repository does not vendor the NuGet package contents. A release process
must obtain notices from the exact restored packages, not from a developer's
memory or from this version list alone. In particular, a binary distribution
must include:

- the GNU GPLv3 `LICENSE` file;
- this notice file;
- the package-provided SkiaSharp/HarfBuzzSharp native
  `THIRD-PARTY-NOTICES.txt` without alteration;
- the Noto Sans `OFL.txt`; and
- the Material Symbols Apache 2.0 `LICENSE.txt`.

Binary distributions must also provide the Corresponding Source in accordance
with section 6 of GPLv3. For downloads, provide clear access instructions next
to the binary for the matching source, including the build and installation
files required by the license. Merely bundling the license and this notice
does not satisfy the source-code requirements.

Every distributed build, whether framework-dependent or self-contained, must be
checked for .NET components included in its exact publish output, such as a
native apphost or bundled runtime files. The applicable .NET notices and
license files must be included whenever the corresponding components are
distributed. A self-contained build normally requires a broader set of .NET
notices because it carries the runtime itself.

A dependency update blocks release until this inventory and the packaged
notices have been reviewed again.

## Build, development, and test dependencies

The repository also resolves Avalonia.BuildServices 11.3.2 and references
Microsoft.NET.Test.Sdk 18.12.0, xUnit.net v3 (`xunit.v3.mtp-off` package 4.0.3),
xunit.runner.visualstudio 4.0.1, and Coverlet Collector 10.1.1. They are fetched
separately through NuGet and are not intended to be included in ShellKrypt
runtime distributions. Each remains governed by its package license. If any
such component is packaged or redistributed, its applicable notices and
license terms must be added here before distribution.
