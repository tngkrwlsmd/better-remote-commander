# BRC Android 에이전트 (원본 프로젝트 참고 자료)

원본 BRC 프로젝트의 네이티브 Kotlin Android 에이전트에 대한 개발 참고 문서입니다. 데스크톱 에이전트와 같이 릴레이에 등록하고 외부 방향 WebSocket을 유지합니다.

> 이 저장소의 현재 기본 브랜치에는 해당 Android 앱 소스와 빌드 브랜치가 없습니다. 아래 내용은 원본 프로젝트의 과거 `feat/android-agent` 개발 구성을 설명하며 현재 BRC에서 설치 가능한 기능을 의미하지 않습니다. 실제 사용 중인 ARC 수정판은 [arc-custom](https://github.com/tngkrwlsmd/arc-custom)을 참고하세요.

- 대상 API 36, 최소 API 26.
- Android 권한 모델을 사용하며 보호된 권한을 몰래 활성화하거나 우회하지 않습니다.
- 공통 파일 전송 도구를 제외하면 도구 이름에는 `android_` 접두사가 붙습니다.

## 연결 방식

1. 앱에서 릴레이 주소를 입력하고 `/device/verify`에서 등록을 승인합니다.
2. 연결 정보를 Android Keystore로 암호화해 저장합니다.
3. 표시되는 포그라운드 서비스가 WebSocket 연결·상태 확인·재연결을 유지합니다. 부팅 시 시작 및 기기에서 중지하는 기능을 지원합니다.
4. 허용된 권한에 해당하는 도구만 제공하도록 설계했습니다.
5. `deviceId`로 대상 기기를 선택합니다.

## 원본 개발판의 기능 및 도구 목록

| 영역 | 도구 |
| --- | --- |
| 핵심 기능 | `android_ping`, `android_get_capabilities`, `android_privilege_status` |
| 기기 정보 | `android_device_info`, `android_battery`, `android_memory`, `android_storage`, `android_network`, `android_bluetooth_info`, `android_list_sensors`, `android_orientation` |
| 음량·화면·진동 | `android_get_volume`, `android_set_volume`, `android_get_brightness`, `android_set_brightness`, `android_set_screen_timeout`, `android_vibrate` |
| 파일 | `android_file_roots`, `android_list_files`, `android_read_file`, `android_write_file`, `android_copy_file`, `android_move_file`, `android_delete_file`, `android_file_info`, `android_search_files` |
| 암호화 파일 전송 | `prepare_file_transfer`, `send_file_transfer`, `receive_file_transfer` (데스크톱 에이전트와 동일한 규약) |
| 접근성 기반 UI 자동화 | `android_ui_tree`, `android_find_element`, `android_click_element`, `android_click_coordinate`, `android_long_press`, `android_swipe`, `android_scroll`, `android_input_text`, `android_focus`, `android_back`, `android_home`, `android_recents`, `android_notifications_panel`, `android_quick_settings`, `android_power_dialog` |
| 화면 | `android_screenshot`, `android_visual_state` (화면 캡처 및 UI 상태) |
| 앱 및 인텐트 | `android_list_apps`, `android_app_info`, `android_open_app`, `android_close_app`, `android_open_activity`, `android_open_intent`, `android_open_url`, `android_open_app_settings`, `android_open_settings`, `android_open_setting`, `android_get_setting`, `android_set_setting` |
| 앱 설치 | `android_install_apk`, `android_install_status`, `android_uninstall_app` (시스템 확인 필요) |
| 알림 | `android_get_notifications`, `android_open_notification`, `android_dismiss_notification`, `android_notification_action`, `android_reply_notification` |
| 클립보드 및 미디어 | `android_get_clipboard`, `android_set_clipboard`, `android_media_sessions`, `android_media_control` |
| 연락처 | `android_get_contacts`, `android_search_contacts`, `android_create_contact` |
| 전화 및 SMS | `android_dial`, `android_make_call`, `android_answer_call`, `android_end_call`, `android_call_state`, `android_get_call_log`, `android_read_sms`, `android_search_sms`, `android_send_sms` |
| 위치 | `android_get_location`, `android_location_providers` |
| 캡처 | `android_camera_info`, `android_camera_capture`, `android_record_audio`, `android_request_screen_projection`, `android_screen_projection_status`, `android_start_screen_recording`, `android_stop_screen_recording` |
| 자동화 작업 | `android_start_task`, `android_task_status`, `android_task_events`, `android_cancel_task` (로컬 다단계 작업 엔진) |
| 관리 권한 모드 | `android_shell`, `android_shizuku_request_permission`, `android_device_owner_set_camera_disabled`, `android_device_owner_set_global_setting`, `android_device_owner_set_keyguard_disabled`, `android_device_owner_set_lock_screen_info`, `android_device_owner_set_permission`, `android_device_owner_set_status_bar_disabled`, `android_device_owner_set_user_restriction` |
| 감사 | `android_audit_log`, `android_clear_audit_log` |

각 도구의 실제 사용 가능 여부는 부여된 권한과 활성 권한 모드에 따라 달라집니다.

## 권한 모드

일반 Android 권한과 접근성·알림 접근을 사용하는 표준 모드, 선택적 Shizuku 및 Device Owner 모드, 별도 Root 어댑터가 설계되었습니다. 연결 유지에 Root는 필요하지 않습니다.

## 보안 모델

- 릴리스는 평문 통신을 거부하며 디버그 빌드의 로컬 시험만 예외입니다.
- 기기 토큰은 Android Keystore로 암호화합니다.
- 포그라운드 서비스는 기기 사용자에게 표시되며 직접 중지할 수 있습니다.
- 민감한 호출 인자는 로컬 감사 기록에 저장하지 않습니다.
- 접근성·알림·화면 캡처·앱 설치·카메라·마이크는 Android의 정상적인 사용자 승인이 필요합니다. 보호된 화면을 우회하지 않습니다.
- 디버그 전용 ADB 검증 코드는 릴리스 APK에 포함되지 않습니다.

## 원본 개발판의 빌드 정보

과거 원본 브랜치의 `apps/android-agent`에서 다음 명령을 사용했습니다. 현재 저장소에는 이 경로가 없어 그대로 실행할 수 없습니다.

```powershell
.\\gradlew.bat clean testDebugUnitTest assembleDebug assembleRelease
```

- 디버그 APK: `app/build/outputs/apk/debug/app-debug.apk`
- 릴리스 APK: `app/build/outputs/apk/release/app-release-unsigned.apk`

원본의 Android 자동 빌드는 JDK 21, API 36 Android SDK, 단위 테스트와 릴리스 APK 빌드, SHA-256 검증을 사용했습니다. 릴리스 APK는 서명되지 않은 상태이며 배포 전 서명이 필요합니다. 서명 키를 저장소에 커밋하면 안 됩니다. 현재 BRC의 GitHub Actions에서는 Android 에이전트를 빌드하지 않습니다.

## 원본 소스 구조

`app/src/main/java/io/github/shahidx0x/brc/android/` 는 다음 영역으로 나뉩니다: `core`, `transport`, `tools`,
`accessibility`, `files`, `apps`, `notifications`, `clipboard`, `media`, `contacts`, `telephony`, `location`,
`capture`, `projection`, `install`, `privilege`, `automation`, `audit`, `permissions`, `service`, `receiver`,
`storage`, `protocol`. 디버그 전용 검증 코드는 `app/src/debug/`에 있습니다.
