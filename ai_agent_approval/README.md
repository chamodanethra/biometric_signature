# Agent Approval

Run `flutter pub get` and `flutter run` from this directory on Android or iOS
with biometrics enrolled. Run `flutter test` for software-only checks.

For iOS without CocoaPods, use Swift Package Manager. The simulator build
was verified with Flutter 3.41.1 and the following commands.

```sh
export FLUTTER_SWIFT_PACKAGE_MANAGER=true
flutter pub get
flutter build ios --simulator --debug --no-pub
```

1. Read public docs and try exporting records. The session log shows the
   automatic allow and deny decisions. Neither action accesses real data.
2. Enroll the demo owner. The app creates or reuses a P-256 key under
   `agent.demo.owner.v1`. It persists across sessions.
3. Request a deployment. Inspect the agent, target, artifact, policy,
   approver, UTC expiry and random request ID. Deny it or sign the request.
4. Retry after two minutes to see expiry. The verifier consumes the pending
   request on the first matching submission. Only a verified request records
   a simulated deployment.

The agent is a scripted menu. The verifier, registration and audit history
live in the same process and reset on restart. No external AI service or
deployment system is connected. This demo trusts local enrollment. A real
service would need independently authenticated enrollment, server-side
authorization, durable atomic request consumption and protected audit storage.
