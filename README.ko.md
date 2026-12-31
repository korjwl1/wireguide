<p align="center">
  <img src="docs/appicon.png" width="128" alt="WireGuide" />
</p>

<h1 align="center">WireGuide</h1>

<p align="center">
  <b>WireGuard를 몰라도 쓸 수 있는 WireGuard VPN 클라이언트</b>
</p>

<p align="center">
  <a href="https://github.com/korjwl1/wireguide/releases/latest"><img src="https://img.shields.io/github/v/release/korjwl1/wireguide?style=flat-square" alt="Release" /></a>
  <a href="https://github.com/korjwl1/wireguide/stargazers"><img src="https://img.shields.io/github/stars/korjwl1/wireguide?style=flat-square" alt="Stars" /></a>
  <a href="#설치"><img src="https://img.shields.io/badge/homebrew-tap-blue?style=flat-square" alt="Homebrew" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey?style=flat-square" alt="Platform" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/korjwl1/wireguide?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="README.md">English</a>
</p>

---

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/06-connected.png" width="400" /><br><sub>VPN 연결됨</sub></td>
    <td align="center"><img src="docs/screenshots/02-editor.png" width="400" /><br><sub>설정 에디터</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/03-autocomplete.png" width="400" /><br><sub>자동완성</sub></td>
    <td align="center"><img src="docs/screenshots/05-settings.png" width="400" /><br><sub>설정</sub></td>
  </tr>
</table>

---

## 만든 이유

WireGuard 클라이언트는 대부분 서버를 직접 구축한 사람을 기준으로 만들어집니다. WireGuide는 그 사람을 뺀 나머지 팀원을 위해 만들었습니다.

IT를 잘 모르는 동료에게 `.conf` 파일 하나를 건넸다면, 동료는 세 단계 안에 연결할 수 있어야 합니다.

1. 파일을 WireGuide 창에 끌어다 놓는다
2. **On**을 누른다
3. (3단계는 없다)

사용자가 보는 WireGuide는 이게 전부입니다. 나머지는 터널이 끊기지 않게 뒤에서 조용히 돌아가는 장치이고, 덕분에 IT 담당자는 *"VPN이 또 안 돼요"* 같은 메시지를 덜 받게 됩니다.

---

## 설계

**겉은 단순하게, 속은 꼼꼼하게.**

UI에서 누를 수 있는 것은 일부러 몇 개만 남겼습니다. WireGuide에 들어가는 기능은 두 가지 조건을 지켜야 합니다.

1. 문제가 생겨도 시스템을 망가뜨리지 않는다.
2. 평소에 쓰는 사람은 그 기능이 있는지 몰라도 된다.

그래서 WireGuide가 하는 일의 대부분은 백그라운드에서 조용히 돌아갑니다.

### 사용자 화면

- `.conf` 파일 드래그 앤 드롭 가져오기(QR, ZIP도 지원)
- **설정 → 일반**에서 **감시 폴더**를 선택하면 여러 컴퓨터에서 터널 설정을 동기화할 수 있습니다. `.conf` 파일을 이름순으로 256개까지 처리하고 동기화 충돌 사본은 건너뜁니다. 터널 이름에는 영문자, 숫자 등 ASCII 문자만 쓸 수 있어서, `회사.conf`와 `집.conf`처럼 한글로만 구분되는 파일은 `tunnel`, `tunnel-1`처럼 번호를 붙입니다. 직접 만든 터널과 이름이 같은 파일은 설정까지 같을 때만 감시 폴더에서 관리합니다.
  - 연결 중이거나 재연결 대기 중인 터널은 연결을 완전히 해제한 뒤 갱신합니다. 원본 파일을 지워도 터널은 남습니다. 앱에서 터널을 삭제하면 같은 내용의 파일로는 터널을 다시 만들지 않습니다. 이후 파일을 수정하면 다시 가져올 수 있습니다.
  - 이 컴퓨터에서 바뀐 파일은 바로 반영합니다. 다른 컴퓨터가 SMB·NFS 공유에서 고친 파일은 다음 확인 때 반영될 수 있습니다. 앱 시작, 잠자기 복귀, 네트워크 변경 때 폴더를 다시 확인합니다.
- 터널마다 큰 토글 하나가 달린 터널 목록(정렬, 너비 조절, 컴팩트 모드 지원)
- 연결하지 않은 터널에서 **연결하면 바뀌는 사항**을 펼치면 DNS 설정, IPv4·IPv6 주소 범위와 로컬 네트워크가 겹치는지 확인할 수 있습니다.
- 연결 상태를 보여 주는 트레이 아이콘
- 터널별 **자동화(Automation)**: 지금 어느 네트워크에 있는지에 따라 터널을 자동으로 연결하거나 끊습니다. 조건은 Wi-Fi SSID, 서브넷, 공유기 MAC 주소이고 "일치" / "불일치"로 비교합니다. 규칙은 우선순위 순서로 적용되며 드래그로 순서를 바꿀 수 있습니다. macOS 14 이상에서는 Wi-Fi(SSID) 규칙을 쓰려면 WireGuide에 위치 서비스 권한을 줘야 합니다. 권한이 없으면 Wi-Fi 이름을 알 수 없어서 "불일치" SSID 규칙이 보류됩니다([아래 설명](#명령줄) 참고).
- 스크립트용 **명령줄 인터페이스**(`wireguide ctl …`). 아래에서 설명합니다.

### 백그라운드 동작

- **슬립/웨이크 복구**: 노트북 덮개를 닫았다 열어도 터널이 다시 연결됩니다.
- **라우트 모니터**: Wi-Fi와 유선랜 사이를 오가도 계속 동작합니다.
- **킬 스위치**(선택, 설정에서 켬): OS 기본 방화벽을 씁니다(macOS `pf`, Windows WFP, Linux `nftables`). 지금은 재연결하는 동안 터널을 다시 만드느라 방화벽 보호를 잠시 멈춥니다. 그동안에는 일반 트래픽이 물리 네트워크로 나갈 수 있습니다. 자세한 내용은 [재연결 정책](docs/DESIGN.md#firewall-suspension-during-reconnect)을 보세요.
- **헬스 체크와 자동 재연결**(선택, 설정 또는 터널별로 켬): 180초 동안 새 핸드셰이크가 없으면 다시 연결합니다. 핸드셰이크를 한 번도 못 한 터널은 처음 트래픽을 보낸 때부터 180초를 기다립니다. 터널마다 ping 검사도 켤 수 있는데, 터널 안쪽 IP 주소가 응답하지 않으면 다시 연결합니다.
- **피어 주소 자동 갱신(DDNS)**(선택, 터널 상세 화면에서 켬): 엔드포인트가 호스트 이름인 피어에 씁니다. 연결 중 약 1분마다 주소를 조회하고, 같은 새 IP가 두 번 확인되면 그 피어의 주소만 바꿉니다. 저장된 설정은 바꾸지 않습니다. DNS가 터널을 거치는 경우처럼 피어와 DNS가 함께 끊기면, 전체 헬스 체크가 꺼져 있어도 터널을 다시 연결해 주소를 새로 조회합니다. 킬 스위치나 DNS 보호가 켜져 있거나 이 터널의 헬스 체크를 껐다면 직접 다시 연결하세요. macOS와 Linux 기본 엔진에서는 IPv4와 IPv6 사이의 변경을 다음 연결 때 반영합니다.
- **DNS 보호**(선택, 설정에서 켬): DNS 쿼리를 터널로만 보냅니다. Windows에서는 풀터널 연결에 자동으로 적용됩니다.
- **충돌 감지**: 다른 VPN(Tailscale, 다른 WG 인터페이스)과 라우트가 겹치거나, 이미 켜져 있는 WireGuide 터널이 같은 인터페이스 Address를 쓰고 있으면 경고합니다. GUI는 기존 터널을 먼저 끌지 묻고, 에디터에는 안내가 표시되며, `wireguide ctl connect`는 경고를 출력한 뒤 그대로 연결합니다.
- **로그 폭주 억제**: 같은 wireguard-go 오류 줄이 반복되면 60초에 한 번만 기록하고, 그사이 생략한 줄 수를 `suppressed_repeats`로 남깁니다.
- **커널 모드 옵션(Windows, Linux)**: 설정에서 데이터 경로를 바꿀 수 있습니다. Windows는 공식 WireGuardNT 드라이버, Linux는 커널 내장 WireGuard 모듈을 씁니다.

### 서버 관리자용 기능

- WireGuard 문법 강조와 자동완성이 되는 설정 에디터(CodeMirror 6)
- DNS 유출 검사와 라우트 테이블 보기. split DNS 터널은 도메인별 리졸버 등록 상태(등록됨 / 등록되지 않음 / 다른 리졸버 / mDNS)를 확인하고, **이름 시험**으로 특정 이름에 어느 리졸버가 응답하는지 볼 수 있습니다.
- 실시간 RX/TX 대시보드
- 멀티 터널: dev / staging / prod를 동시에 연결해 둘 수 있습니다.
- 터널별 메모와 연결 기록

### 제외한 기능

- 계정, 텔레메트리, "Pro" 요금제
- WireGuard 외의 프로토콜
- 요청하지 않은 번들 부가 기능

---

## 기능보다 안정성

WireGuide는 다른 데스크톱 VPN 클라이언트보다 설정 항목이 일부러 적습니다. 대신 들어간 몇 가지는 눈에 띄지 않고 믿을 수 있게 동작하는 것을 목표로 합니다.

- **권한 분리.** 바이너리 하나가 두 가지 모드로 실행됩니다. GUI는 일반 권한으로 돌고, 작은 helper가 root / 관리자 권한으로 돕니다. 둘은 로컬 Unix 소켓(macOS/Linux)이나 named pipe(Windows)로 통신합니다. HTTP나 네트워크로 노출되는 것은 없습니다.
- **macOS helper 기동.** 설치가 끝나면 소켓에 접속이 들어올 때 launchd가 helper를 띄웁니다. 관리자 인증은 설치, 업그레이드, 복구할 때만 요구합니다. CLI가 상태를 확인하려고 접속해도 자동화는 켜지지 않습니다.
- **OS 기본 방화벽.** 킬 스위치는 `pf`(macOS), WFP(Windows), `nftables`(Linux)를 씁니다. 보호가 언제 멈추는지는 [재연결 정책](docs/DESIGN.md#firewall-suspension-during-reconnect)에 적혀 있습니다.
- **WireGuard 엔진.** 기본은 [wireguard-go](https://git.zx2c4.com/wireguard-go)이고 Windows에서는 Wintun과 함께 씁니다. 설정에서 Windows는 공식 WireGuardNT 커널 드라이버로, Linux는 커널 내장 WireGuard 모듈로 바꿀 수 있습니다. 표준 WireGuard 설정을 그대로 씁니다.
- **검증 기록.** Pull request마다 Windows/macOS/Linux 테스트 매트릭스가 돕니다. 실제 하드웨어 검사는 어떤 장비에서 어떤 시나리오를 돌렸는지 기록합니다. [테스트 커버리지](#테스트-커버리지)와 [0.6.0 검증 보고서](docs/analysis/macos-native-verification-20261015.md#full-application-verification--2026-10-21)를 보세요.

문제가 생기면 로그를 확인하세요. 로그는 평문이고 유료 기능 뒤에 숨겨져 있지 않습니다. 이슈를 열 때 함께 첨부해 주세요.

- **모든 플랫폼:** 앱의 **로그** 탭에서 실시간 로그를 볼 수 있고, **복사**를 누르면 클립보드에 담깁니다.
- **macOS:** helper가 `/var/log/wireguide-helper.log`(로테이션됨)와 `/var/log/wireguide-helper.stderr.log`(panic과 런타임 출력)에 기록합니다. 두 파일 모두 root만 읽을 수 있습니다(권한 0640). `sudo tail -n 200 /var/log/wireguide-helper.log /var/log/wireguide-helper.stderr.log`로 확인하세요.
- **Windows:** `WIREGUIDE_HELPER_STDERR=1`을 설정했을 때만 helper가 로그 파일을 남깁니다. 위치는 `%ProgramData%\wireguide\helper-stderr.log`(로테이션됨)이고, 같은 폴더에 `helper-stderr.panic.log`도 생깁니다.
- **Linux:** helper 로그 파일이 없습니다. 로그 탭을 쓰세요.

---

## 설치

릴리스 빌드는 **macOS 12 이상(Apple Silicon 전용)**, **Windows 11(amd64/arm64)**, **Linux(DEB/RPM, amd64/arm64)**에서 동작합니다. 실제로 테스트한 하드웨어와 버전은 아래 [테스트 커버리지](#테스트-커버리지)를 보세요.

### macOS (Homebrew, 권장)

```bash
brew tap korjwl1/tap
brew install --cask wireguide
```

### macOS (수동)

[Releases](https://github.com/korjwl1/wireguide/releases)에서 내려받아 압축을 풀고 `/Applications`로 옮깁니다.

> macOS에서 "앱이 손상되었습니다"라는 경고가 뜨면 `xattr -cr /Applications/WireGuide.app`을 실행하세요.

### Windows (설치 파일)

[Releases](https://github.com/korjwl1/wireguide/releases)에서 최신
`WireGuide-windows-amd64.exe`(또는 `-arm64.exe`) 설치 파일을 내려받아 실행합니다.
NSIS 설치 프로그램은 앱 바로가기와 제거 항목을 만들고 설치 폴더를 `PATH`에
추가합니다. 서비스는 등록하지 않습니다. 특권 helper는 앱이 필요할 때 관리자 승인을
받아 띄웁니다.

> Windows SmartScreen이 "알 수 없는 게시자" 경고를 띄울 수 있습니다. 지금은
> 바이너리에 코드 서명이 없기 때문입니다. "추가 정보" → "실행"을 누르세요.

### Linux (DEB / RPM)

[Releases](https://github.com/korjwl1/wireguide/releases)에서 배포판에 맞는 패키지를
내려받아 설치합니다.

Debian 13+ / Ubuntu 24.04+: `WireGuide-linux-amd64.deb`(또는 `-arm64.deb`)

```bash
sudo apt install ./WireGuide-linux-amd64.deb
```

Fedora와 호환 RPM 배포판: `WireGuide-linux-amd64.rpm`(또는 `-arm64.rpm`)

```bash
sudo dnf install ./WireGuide-linux-amd64.rpm
```

RPM 설치에는 GTK 4와 WebKitGTK 6.0이 필요합니다.
RHEL 계열에서는 배포판 버전과 활성화한 저장소에 따라 설치 가능 여부가 다릅니다.
업데이트는 패키지 관리자로 합니다. Linux에서는 앱이 업데이트할 때 Releases 페이지를 엽니다.

패키지는 앱 메뉴 항목과 트레이 연동을 등록합니다. 특권 helper는 상시 서비스가
아니라 PolicyKit을 거쳐 필요할 때만 실행됩니다.

### 업데이트

업데이트 알림이나 **설정 → 정보 → 업데이트 확인**을 쓰세요. Homebrew로 설치했다면
Homebrew로 업데이트합니다. 직접 내려받은 macOS 앱과 설치 프로그램으로 설치한 Windows
앱은 릴리스를 내려받아 서명된 체크섬과 아티팩트 버전을 확인한 뒤 설치하고 다시
실행합니다. 지원하지 않는 설치 구성과 Linux는 Releases 페이지를 여는 방식으로
대신합니다.

터널 설정을 저장할 때 helper 업데이트 안내가 나오면 WireGuide를 완전히 종료한 뒤
업데이트된 앱을 다시 여세요. 새 helper가 터널의 사용 여부를 확인할 때까지 기존
설정 파일은 그대로 유지됩니다.

터미널에서 `brew upgrade`를 실행해도 이미 실행 중인 앱은 다시 시작되지 않습니다.
업그레이드한 뒤 WireGuide를 종료했다가 다시 여세요. 설치나 helper 업그레이드에는
관리자 승인이 필요할 수 있습니다. macOS에서 백그라운드 서비스가 꺼져 있다면
**시스템 설정 → 일반 → 로그인 항목 및 확장 프로그램**에서 WireGuide를 허용한 뒤
**다시 시도**를 누르세요. 다시 설치해도 이 설정은 바뀌지 않습니다.

### 소스에서 빌드

Go 1.26.x가 필요합니다. Go 1.27은 macOS 12를 지원하지 않습니다. `brew install go`는
최신 Go를 설치하므로 1.26 릴리스를 따로 설치하세요. Node.js는 `.nvmrc`에 적힌 버전을
씁니다. Linux에서는 GTK 4와 WebKitGTK 6.0 개발 패키지도 필요합니다. 전체 준비 과정은
[CONTRIBUTING.md](CONTRIBUTING.md)에 있습니다.

```bash
go install github.com/go-task/task/v3/cmd/task@v3.55.0
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0

task build
./bin/wireguide
```

### macOS 앱 삭제와 helper 정리

`WireGuide.app`만 지우면 특권 launchd helper는 설치된 채로 남습니다. 앱 번들이 잠시
없어졌다고 해서 앱이 복구용 실행 파일을 자동으로 지우지는 않습니다. 앱 안에 helper
제거 기능은 없습니다.

앱을 지우기 전에 모든 터널을 끊고 `wireguide ctl stop`을 실행하세요. helper가
DNS와 방화벽 정리를 마칠 수 있도록, helper를 지우기 전에 종료를 끝까지 마쳐야
합니다. 연결된 상태에서 이미 앱을 지웠다면 같은 버전을 잠시 다시 설치해 종료부터
마치세요.

Homebrew로 설치했다면 `brew uninstall --zap wireguide`가 helper 등록과 실행 파일까지
지웁니다. **`--zap`은 사용자 앱 데이터도 지우므로 프로필과 설정을 먼저 백업하세요.**
수동으로 설치했다면 종료가 성공한 뒤 helper의 등록 정보와 파일만 지웁니다.

```sh
sudo launchctl bootout system/com.wireguide.helper
sudo rm -f /Library/LaunchDaemons/com.wireguide.helper.plist /Library/PrivilegedHelperTools/com.wireguide.helper
sudo rm -f /var/run/com.wireguide.helper.sock /var/run/wireguide/wireguide.sock
```

파일 삭제는 작업이 멈춘 뒤에만 진행하세요. launchctl이 이미 없다고 알려 준 경우도
괜찮습니다. 정리에 실패했다면 복구 저널은 남겨 두세요. 그 파일을 지워도 DNS나 방화벽
상태가 되돌아오지는 않습니다.

### 테스트 커버리지

수동 QA는 실제 하드웨어에서 하지만, 가진 하드웨어로 모든 조합을 다루지는 못합니다.
실제로 검증한 범위는 다음과 같습니다.

| 플랫폼 | 테스트 환경 | 유선랜 | Wi-Fi |
|--------|------------|:------:|:-----:|
| macOS | macOS 26.4 (Tahoe), Apple Silicon | ✅ | ✅ |
| Windows | Windows 11 (amd64), 데스크톱 PC | ✅ | ⚠️ 제대로 테스트하지 못함 |
| Linux | Raspberry Pi OS Lite (arm64) | ⚠️ 테스트하지 않음 | ✅ |

이 표에는 예전 하드웨어 검증 결과도 들어 있습니다. 0.6.0에서는 Windows 11 실행 검사와
macOS 26.4.1 arm64 Wi-Fi/슬립/웨이크 검사를 했습니다. Linux는 CI 테스트, 격리 환경의
nftables 커널 검사, 네이티브 빌드와 DEB 패키징으로 확인했습니다. macOS 슬립 테스트는
소프트웨어로 일으킨 짧은 주기이고, 밤새 대기하거나 실제로 덮개를 닫은 경우는 아닙니다.
자세한 [실행 보고서](docs/analysis/macos-native-verification-20261015.md#completed-sleepwake-results)에
이 차이와 남은 하드웨어 한계가 적혀 있습니다.

테스트하지 못한 칸은 Wi-Fi에 의존하는 기능에서 특히 중요합니다. Windows의 SSID 기반
자동화 규칙과 Wi-Fi↔유선 전환, Linux의 유선 게이트웨이/서브넷 감지가 여기에 해당합니다.
**이 범위에서 오류를 만나면 꼭
[이슈로 알려 주세요](https://github.com/korjwl1/wireguide/issues/new/choose).**
저희에게 없는 하드웨어의 문제는 제보가 있어야만 고칠 수 있습니다.

---

## DNS

`[Interface]`의 `DNS =`에는 IP 서버, 검색 도메인, split DNS 도메인을 적을 수 있습니다.

```ini
DNS = 10.0.0.1                          # all queries go to the tunnel (default)
DNS = 10.0.0.1, corp.example            # plus a search domain
DNS = 192.168.1.1, ~corp.lan, ~1.168.192.in-addr.arpa
```

- **`~` 항목이 없으면** 전역 모드입니다. 연결하는 동안 터널의 서버가 시스템 DNS를 대신하고, 연결을 끊으면 원래대로 돌아갑니다.
- **`~이름` 항목이 하나라도 있으면** split 모드입니다. 터널의 서버는 `~` 도메인에만 쓰이는 보조 리졸버로 추가됩니다. 시스템 DNS(와 사용자가 설정한 검색 도메인)는 건드리지 않고, 이 터널에는 DNS 보호도 적용하지 않습니다. 목록에 `~` 없이 적은 호스트 이름은 매치 도메인이자 검색 도메인이 되어 짧은 이름이 확장됩니다. 서버 IP가 적어도 하나 있어야 하고, 그 서버는 `AllowedIPs`로 닿을 수 있어야 합니다.
- 역방향 영역(`~1.168.192.in-addr.arpa`)은 자동으로 만들지 않습니다. 직접 추가하세요.
- split DNS는 macOS 보조 리졸버나 Linux systemd-resolved(`resolvectl`)를 씁니다. 이 기능을 쓸 수 없는 환경에서는 split DNS를 명시한 설정이 연결에 실패합니다. Windows도 마찬가지입니다. 요청한 DNS 처리를 몰래 건너뛰는 일은 없습니다.

macOS에서 매치된 도메인의 리졸버가 NXDOMAIN을 돌려주면 로컬 DNS로 다시 묻지 **않습니다**. 그래서 `~` 도메인 아래에 로컬에만 있는 이름은 조회에 실패합니다. `dig`, `nslookup`, `host`는 `/etc/resolv.conf`를 읽어서 보조 리졸버를 거치지 않습니다. 테스트할 때는 `dscacheutil -q host -a name <host>`(또는 `ping`/`curl`)를 쓰세요. `.local`로 끝나는 매치 도메인은 터널 대신 mDNS가 응답할 수 있습니다.

---

## 명령줄

WireGuide에는 스크립트와 자동화에 쓸 작은 CLI `wireguide ctl`이 들어 있습니다.
`tailscale`/`tailscaled`처럼 이미 실행 중인(이미 권한을 받은) helper와 로컬 소켓으로
통신합니다. 그래서 `wg-quick`과 달리 명령마다 `sudo`가 필요 없고, macOS/Windows/Linux에서
똑같이 동작하며, GUI와 같은 터널 저장소를 씁니다.

Homebrew, Windows 설치 프로그램, DEB/RPM 패키지로 설치했다면 `wireguide`가 `PATH`에
들어 있습니다. macOS에 수동으로 설치했다면 앱 번들 안의 바이너리를 직접 부르세요.
`/Applications/WireGuide.app/Contents/MacOS/wireguide ctl …`

```
wireguide ctl start                     # launch WireGuide (app + helper) and wait
wireguide ctl stop                      # quit WireGuide (app + helper)

wireguide ctl status [--json]           # connection status (dns=global|split(...)|search|none = intended DNS mode)
wireguide ctl list [--json]             # list tunnels (● = connected)
wireguide ctl connect <name>            # connect a tunnel
wireguide ctl disconnect [name]         # disconnect one (or all)
wireguide ctl import <file> [name]      # import a .conf
wireguide ctl rename <old> <new>
wireguide ctl delete <name>

# Automation — per-tunnel connect/disconnect rules (top rule wins on conflict):
wireguide ctl automation                # what the engine decides right now
wireguide ctl automation rules <name>   # list a tunnel's rules
wireguide ctl automation add <name> <connect|disconnect> <cond>
    #   cond = ssid:<wifi>  subnet:<CIDR>  mac:<gateway-MAC>  else
    #   negated: not-ssid:<wifi>  not-subnet:<CIDR>  not-mac:<MAC>
wireguide ctl automation rm <name> <n>

# Settings & diagnostics:
wireguide ctl set killswitch <on|off>       # block non-VPN traffic if the tunnel drops
wireguide ctl set dns-protection <on|off>   # pin DNS to the tunnel
wireguide ctl set healthcheck <on|off>
wireguide ctl set pin-interface <on|off>
wireguide ctl set loglevel <debug|info|warn|error>
wireguide ctl dnsleak                        # DNS leak check (split DNS: per-domain resolver check)
wireguide ctl routes                         # OS routing table

# Teach coding agents (Claude Code, Codex, ...) how to drive the CLI:
wireguide ctl install-skills [--target claude,codex,opencode,hermes]

# e.g. turn the work VPN off on the office network, on everywhere else:
wireguide ctl automation add work disconnect mac:b0:38:6c:54:8b:ab
wireguide ctl automation add work connect else

# e.g. a tunnel for a remote site: off at home, on anywhere else:
wireguide ctl automation add remote disconnect ssid:HomeWiFi
wireguide ctl automation add remote connect not-ssid:HomeWiFi
```

**"불일치" 규칙.** 부정 규칙은 값을 알고 있고 그 값이 다를 때만 일치합니다. 값을 모르는
동안에는 터널을 그대로 두고 다음 규칙도 *확인하지 않습니다*. 값을 모르는 경우는 로밍
중이라 Wi-Fi 이름이 비어 있을 때, 네트워크가 바뀐 지 15초가 안 됐을 때, 기본 라우트가
없을 때입니다. macOS 14 이상에서는 WireGuide에 위치 서비스 권한이 없을 때도 Wi-Fi
이름을 알 수 없습니다. 이때 "불일치" SSID 규칙은 **시스템 설정 → 개인정보 보호 및 보안
→ 위치 서비스**에서 권한을 줄 때까지 보류됩니다.

유선랜이나 USB 테더링 연결에서 Wi-Fi
이름이 비어 있으면 "Wi-Fi 없음"으로 보고 일치로 처리합니다. 긍정 규칙은 그대로입니다.
지연 없이 판단하고, 값을 모르면 일치하지 않는 것으로 봅니다.

터널을 직접 연결하거나 끊으면 자동화는 네트워크가 다른 상태(SSID, 인터페이스, 게이트웨이,
서브넷)로 바뀔 때까지 그 터널을 건드리지 않습니다. 직접 켠 경우에도 슬립/웨이크 뒤의
전송 경로 복구는 그대로 합니다. 직접 끈 경우에는 복원하지 않습니다. 부정 규칙이 들어 있는
규칙 목록은 따로 저장해서, 이전 버전이 이를 긍정 규칙으로 잘못 읽지 않게 합니다. 대신
다운그레이드하면 그 목록은 동작하지 않습니다. 자동 연결은 LAN과 겹치는 라우트를 빼고
연결하고, 사용자가 직접 연결하면 설정에 적힌 라우트를 그대로 씁니다.

연결, 연결 해제, 상태 확인은 앱(또는 앱의 helper)이 실행 중이어야 합니다.
`wireguide ctl start`로 시작하거나 앱을 여세요. 그 밖에는 아무것도 몰래 VPN을 띄우지
않습니다. list, import, rename, delete와 자동화 규칙 편집은 로컬 파일을 직접 다루므로
앱 없이도 됩니다.

---

## 아키텍처

```mermaid
graph LR
    subgraph GUI["GUI 프로세스 (일반 권한)"]
        A1[Wails + Svelte]
        A2[설정 에디터]
        A3[시스템 트레이]
        A4[진단 도구]
    end

    subgraph Helper["Helper 프로세스 (root)"]
        B1[wireguard-go + wgctrl]
        B2[TUN / 라우팅 / DNS]
        B3[킬 스위치 / 방화벽]
        B4[재연결 모니터]
        B5[라우트 모니터]
    end

    GUI <-->|"JSON-RPC over UDS"| Helper
```

- **단일 바이너리**: `wireguide`가 GUI나 helper로 실행됩니다(`--helper` 플래그).
- **권한 분리**: GUI는 일반 권한, helper는 root로 실행됩니다.
- **IPC**: Unix 소켓(macOS/Linux)이나 named pipe(Windows) 위의 JSON-RPC

창을 닫으면 앱은 트레이에 남고 터널도 그대로 유지됩니다. 앱을 종료하면 모든 터널을
끊고 helper도 멈춥니다.

---

## 기술 스택

| 구성 요소 | 기술 |
|-----------|------|
| 언어 | Go 1.26.12+ |
| GUI | [Wails v3](https://wails.io) |
| 프런트엔드 | Svelte + Vite |
| WireGuard | [wireguard-go](https://git.zx2c4.com/wireguard-go) + [wgctrl-go](https://github.com/WireGuard/wgctrl-go) |
| 에디터 | [CodeMirror 6](https://codemirror.net/) |
| 방화벽 | macOS `pf` / Linux `nftables` / Windows WFP (Filtering Platform) |
| 다국어 | 영어, 한국어, 일본어, 중국어 간체, 스페인어 |

---

## 기여

개발 환경 준비와 가이드라인은 [CONTRIBUTING.md](CONTRIBUTING.md)를 보세요.

버그를 찾았다면 [이슈를 등록](https://github.com/korjwl1/wireguide/issues/new/choose)해 주세요.

---

### 다운그레이드할 때의 자동화 규칙

이전 버전은 따로 저장된 부정 규칙 목록을 실행하지 못하지만, `config.json`을 다시 쓸 때
모르는 필드를 지워 버릴 수 있습니다. 현재 버전은 부정 규칙을 저장하기 전에 같은 폴더에
실행되지 않는 백업 `config.json.automation-v2-backup`을 남깁니다. 이 백업은 이전 버전이
파일을 다시 쓰거나, 다시 업그레이드한 뒤 관련 없는 설정을 저장해도 남아 있습니다.
자동으로 실행되는 일은 없습니다.

다시 업그레이드한 뒤 새 규칙을 저장하면, 현재 백업을 바꾸기 전에 내용이 다른 이전 백업을
`config.json.automation-v2-backup.recovery-<sha256>`으로 보존합니다. 복구 사본과 백업 오류는
설정 화면에 표시됩니다. 백업을 쓸 수 없어도 관련 없는 설정은 저장할 수 있지만, 확장 규칙을
바꾸려면 백업 전환이 성공해야 합니다.

다운그레이드하기 전에 `config.json`도 직접 복사해 두세요. 이전 버전이 부정 규칙을 지워
버렸다면 앱을 종료하고 백업을 확인한 뒤, 백업의 automation 객체를 `config.json`에 직접
되돌려 놓고 현재 버전을 다시 여세요. 부정 규칙을 이전 버전 바이너리로 편집하지 마세요.

## 코드 서명

SignPath Foundation 오픈소스 프로그램 승인이 끝나면 Windows 설치 파일은 SignPath로
코드 서명됩니다. 서명 정책은 [SIGNING-POLICY.md](SIGNING-POLICY.md)에 있습니다.

> Free code signing provided by [SignPath.io](https://signpath.io),
> certificate by [SignPath Foundation](https://signpath.org).

승인 전까지는 서명 없는 빌드로 릴리스되며, 처음 실행할 때 SmartScreen이 "알 수 없는
게시자" 경고를 띄웁니다.

---

## 후원

<a href="https://github.com/sponsors/korjwl1">
  <img src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-pink?style=for-the-badge&logo=github" alt="Sponsor" />
</a>

WireGuide가 유용했다면 후원으로 개발을 응원해 주세요.

---

## 라이선스

[MIT](LICENSE)

---

## 기여자

여러 릴리스에 걸쳐 코드와 개선 사항을 기여해 주신 분들입니다.
일부 기여는 개별 PR을 그대로 병합하는 대신, 프로젝트에 맞게 조정해 더 큰 변경에 함께 반영했습니다.

| 기여자 | 기여 내용 |
|--------|-----------|
| [@ajshovon](https://github.com/ajshovon) | Linux amd64/arm64 RPM 패키징, 패키지 CI·문서, 업데이트 시 운영체제에 맞는 패키지 형식 선택 ([#47](https://github.com/korjwl1/wireguide/pull/47)). |
| [@axelrindle](https://github.com/axelrindle) | `wireguide ctl status`와 `list`에 프로그램에서 읽기 쉬운 `--json` 출력 추가 ([#33](https://github.com/korjwl1/wireguide/pull/33)). |
| [@bitworks-io](https://github.com/bitworks-io) | DNS 보호·Split DNS, 부정 조건 자동화와 helper 소켓 활성화 ([통합 PR #54](https://github.com/korjwl1/wireguide/pull/54)); 연결 기록, 잠자기를 고려한 상태 검사, DNS 에디터 도움말·모드 표시, 자동화 상태, 알림과 helper 로그 개선 ([v0.7.0 통합](https://github.com/korjwl1/wireguide/commit/b49faaa)); 중복 Address 경고, 도메인별 DNS 진단, macOS 위치 서비스 상태 안내와 반복 경고 제한 ([#79](https://github.com/korjwl1/wireguide/pull/79), [#80](https://github.com/korjwl1/wireguide/pull/80), [#81](https://github.com/korjwl1/wireguide/pull/81), [#82](https://github.com/korjwl1/wireguide/pull/82)). |
| [@PedroFlores199](https://github.com/PedroFlores199) | 스페인어 UI 번역 ([#77](https://github.com/korjwl1/wireguide/pull/77)). |
| [@yunsmall](https://github.com/yunsmall) | 중국어 간체 UI·Windows 네이티브 메시지 번역 ([#58](https://github.com/korjwl1/wireguide/pull/58)); Windows WireGuardNT 백엔드와 엔진 선택 설정 ([#59](https://github.com/korjwl1/wireguide/pull/59)); Linux 커널 WireGuard 백엔드 ([#62](https://github.com/korjwl1/wireguide/pull/62), [v0.7.0 통합](https://github.com/korjwl1/wireguide/commit/b49faaa)). |

[이슈](https://github.com/korjwl1/wireguide/issues)를 통해 버그를 제보하고, 릴리스를 테스트하고, 변경을 검토하고, 의견을 나눠 주시는 모든 분께도 감사드립니다.
