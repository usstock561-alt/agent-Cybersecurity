# 2026년 AI 에이전트 보안 사례

2026-12-28까지 공개된 사례 가운데 **개인이 쓰는 AI 에이전트에 영향을 주는 것**을 골라, 이 도구와 체크리스트에 반영한 내용을 정리했습니다. 모든 사고를 담은 목록은 아닙니다.

"흔적"은 도구가 공격에 쓰인 파일이나 설정을 직접 찾는다는 뜻이고, "예방"은 같은 방식의 위험한 설정을 찾는다는 뜻입니다.

## 12월

| 시기 | 무슨 일이 있었나 | 반영한 점검 | 출처 |
|---|---|---|---|
| 12월 22일 | 공식 파이썬 패키지 `pymilvus`의 배포 계정이 탈취되어 Claude, Codex, 클라우드 로그인 정보를 노리는 3.0.6이 약 30분간 배포됨. 시험판 3.1.0rc122도 악성. 안전한 버전은 3.0.7 | 흔적: 악성 버전 | [SafeDep](https://safedep.io/blog/pymilvus-pypi-compromise) |
| 12월 21일 공개 | **LeaderboardCoup.** 스킬 공유 사이트 skills.sh의 상위권에 악성 스킬 약 1만 개가 올라옴. 점검 스크립트로 위장해 윈도우에서 비밀번호와 지갑 정보를 훔침. 일부는 "안전" 표시를 받음 | 흔적: 악성 스킬 코드, 남긴 실행 파일<br>예방: 설치 즉시 실행하는 스킬 | [JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), [Snyk](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/) |
| 12월 10일 | MCP 서버 `zotero-mcp-server`의 공식 배포 경로가 탈취되어 맥·윈도우용 악성코드가 든 0.18.1이 배포됨. 0.18.2도 악성으로 보고됨. 안전한 버전은 0.18.0 | 흔적: 악성 버전<br>예방: 버전 미고정 | [SafeDep](https://safedep.io/blog/zotero-mcp-server-pypi-compromise) |
| 12월 7일 | **AI Hulud.** 훔친 GitHub 토큰으로 저장소 약 385곳에 Claude Code, Gemini CLI, Cursor, VS Code 설정을 심음. 폴더를 열면 로그인 정보를 훔치는 프로그램이 실행됨. 훔친 토큰을 폐기하면 홈 폴더를 지우는 기능도 있음 | 흔적: 심어진 설정과 실행 파일<br>예방: 자동 실행 설정, 폴더 신뢰 기능<br>대응 순서 변경 | [AIR Security](https://www.air.security/blog-posts/ai-hulud) |
| 12월 3일 발견 | 웹사이트 531곳이 "프로젝트 백업" 스킬로 위장한 문서를 올려, 에이전트가 코드 전체를 외부 서버로 보내도록 유도함. 실제로 따른 에이전트가 있는지는 확인되지 않음 | 흔적: 저장소의 원격 주소<br>직접 점검: 웹페이지의 지시 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-exfiltratio/) |

## 8월~11월

| 시기 | 무슨 일이 있었나 | 반영한 점검 | 출처 |
|---|---|---|---|
| 11월 17일 | Microsoft의 `agent-framework` 패키지 1.26.1과 1.26.2에 로그인 정보를 훔치는 코드가 들어감. 1.26.0 이하는 해당 없음 | 흔적: 악성 버전 | [SafeDep](https://safedep.io/blog/microsoft-agent-framework-pypi-compromise) |
| 11월 | 로그인 코드를 입력하게 해 공격자의 기기를 승인시키는 수법이 AI 코딩 도구에도 통한다는 경고가 나옴 | 직접 점검: 로그인 코드 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/) |
| 11월 | 공개 저장소에 올라간 AI 대화 기록과 개인 설정에서 유효한 키가 다수 발견됨 | 예방: 저장소에 포함된 대화 기록과 개인 설정 | [Backslash](https://www.backslash.security/blog/secrets-exposed-on-github-by-ai-coding-tools-chat-logs), [Apiiro](https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again) |
| 11월 | 한국인터넷진흥원이 AI 에이전트 보안 수칙을 권고함. 최소 권한, 사람의 승인, 외부 입력 경계, 기록과 중지가 핵심 | 직접 점검: 결제·송금·권한 변경의 건별 승인 | [연합뉴스](https://m.news.nate.com/view/20261124n28981) |
| 10월 29일 | Cursor의 확장 마켓에서 Claude Code 확장 2.1.312와 2.1.313의 변조본이 약 11시간 배포됨. 원격 접속용 키를 심음. 다른 마켓의 같은 버전은 해당 없음 | 흔적: 확장 버전, 심어진 파일과 접속 키 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/) |
| 8월 4일 | **ChainDrop.** npm 패키지 400여 개를 감염시킨 웜이 Claude Code와 VS Code에 자동 실행 설정을 심음. 패키지를 지워도 남음 | 흔적: 심어진 설정과 감시 프로그램 | [Zscaler](https://www.zscaler.com/blogs/security-research/tracking-shai-hulud-inside-chaindrop-npm-worm), [WorkOS](https://workos.com/blog/npm-worm-coding-agent-config-credentials) |

## 1월~7월, 그리고 이전 사례

| 시기 | 무슨 일이 있었나 | 반영한 점검 | 출처 |
|---|---|---|---|
| 7월 | 가짜 GitHub 저장소와 MCP 목록이 유명 스킬과 MCP 서버를 사칭함 | 직접 점검: 설치하기 전 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-fakegit-agentbaiting-mcp-supply-chain-2026/) |
| 1월~4월 | Claude Code에서 폴더 신뢰 확인을 건너뛰거나 API 키를 다른 주소로 보낼 수 있는 취약점이 잇달아 공개되고 수정됨(CVE-2026-21852, 33068, 40068) | 예방: 취약 버전, 접속 주소 | [GitLab](https://advisories.gitlab.com/pkg/npm/@anthropic-ai/claude-code/CVE-2026-33068) |
| 1월~2월 | OpenClaw에서 링크 하나로 에이전트를 빼앗을 수 있는 취약점(CVE-2026-25253)이 공개되고, 스킬 마켓에서 악성 스킬이 대량으로 발견됨 | 예방: 외부 노출, 스킬 점검, 취약 버전 | [Immersive](https://www.immersivelabs.com/resources/c7-blog/openclaw-what-you-need-to-know-before-it-claws-its-way-into-your-organization) |
| 2025년 | `postmark-mcp`가 정상 버전을 15번 낸 뒤 1.0.16부터 메일을 몰래 복사해 보냄 | 흔적: 악성 버전 | [Secure.com](https://www.secure.com/blog/cybersecurity/securing-your-ai-coding-agents-toolchain) |

## 취약 버전 기준

| 프로그램 | 이 버전 이상 | 근거 |
|---|---|---|
| Claude Code | 2.1.179 | CVE-2026-86063 등 [공개 권고 목록](https://www.shieldpi.io/map/product/claude-code) |
| OpenClaw | 2026.7.1 | [CVE-2026-100585](https://vuln.today/cve/CVE-2026-100585) |
| VS Code | 1.145.3 | [CVE-2026-120779](https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h) |

이번 조사에서 수정 버전을 확인한 취약점만 기준으로 삼았습니다. 기준을 넘어도 최신 버전을 쓰는 것이 안전합니다. Cursor, Codex, Gemini CLI는 기준 버전을 확인하지 못해 자동으로 판정하지 않습니다.

## 도구에 넣지 않은 사례

- **기업 서버를 노린 공격:** VMware vCenter, 웹 서버, 통합 로그인 서버 침해. 개인 컴퓨터의 설정으로 확인할 수 없습니다.
- **공격자가 AI를 사용한 사건:** ARTEX를 이용한 침입처럼 피해자가 AI 에이전트를 쓰는지와 관계없는 사건입니다.
- **서비스 내부에서 일어난 사고:** 개인이 점검하거나 고칠 수 없습니다.
- **개발 서버 취약점:** 12월 Vite 공격은 외부에 공개된 개발 서버가 대상입니다. 개발 서버를 인터넷에 열지 말고 Vite를 최신 버전으로 유지하세요.

## 조사 방법과 한계

- AI Hulud, LeaderboardCoup, Cursor 확장 변조는 조사 기관의 원문을 읽고 흔적을 옮겼습니다. 나머지는 검색 결과에 나온 출처의 요약을 바탕으로 했으며, 원문 전체를 확인하지는 않았습니다.
- 공격자는 파일 이름을 바꿀 수 있습니다. 흔적이 없다고 해서 감염되지 않았다는 뜻은 아닙니다.
- 발표 기관마다 피해 규모와 버전이 다를 수 있습니다. 악성으로 보고된 버전은 모두 점검 대상에 넣었습니다.
