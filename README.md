# hacktivated

iOS 1-10 ARM32 hacktivator

iOS <8:

```sh
hacktivated /usr/libexec/lockdownd lockdownd.patched
```

iOS 8:

```sh
hacktivated /System/Library/PrivateFrameworks/MobileActivation.framework/Support/mobactivationd mobactivationd.patched
```

iOS 9+:

```sh
hacktivated /usr/libexec/mobileactivationd mobileactivationd.patched
```
