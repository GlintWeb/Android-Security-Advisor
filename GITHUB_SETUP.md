# Publish to GitHub
Confirm ownership and GPL-3.0-only licensing before making the repository public. Confirm security contact and review dependencies. Create an empty repository named Android-Security-Advisor (do not initialize README or license). Extract this archive, open a terminal in the extracted directory and run:

```sh
git init -b main
git add .
git diff --cached --stat
git commit -m "Prepare Android Security Advisor 0.6.8.5"
git remote add origin https://github.com/YOUR_USERNAME/Android-Security-Advisor.git
git push -u origin main
```

Review the Windows build workflow result. After real Windows testing, create tag v0.6.8.5 and a GitHub Release. Publish a complete tested distribution with required notices and SHA-256, only after confirming redistribution rights. Apply separately to SignPath Foundation if eligible; GitHub publication alone does not remove SmartScreen. No signing credentials or automatic signing workflow are included.
