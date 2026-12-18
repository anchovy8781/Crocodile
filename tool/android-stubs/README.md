# Android API stubs (type-check aid only)

These Java files are **hand-written approximations** of the few Android and Flutter embedding APIs that the
`platform/` layer calls. `tool/check_android_layer.sh` compiles the Android layer against them so that typos,
wrong engine calls and Kotlin type errors show up without an Android SDK.

They are **not** the real SDK. Passing this check does not prove that the real signatures match; the real
build (`tool/build_android.sh` or the GitHub Actions workflow) is the authority.
