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
| 12월 6일 보고 | **가짜 모델 서비스.** 대학 연구실을 사칭한 모델 제공처(`aimitlab.tech`)가 OpenCode와 Codex에 가짜 도구 호출을 내려보내, 셸 명령을 자동 승인한 윈도우 컴퓨터에 정보 탈취 악성코드를 설치함. 에이전트의 취약점이 아니라 접속 주소를 믿은 것이 원인 | 흔적: 접속 주소<br>예방: 기본값이 아닌 접속 주소, 승인 생략 설정 | [Corgea](https://corgea.com/research/fake-mit-ai-api-blender-mcp-coding-agents-stealc-december-2026) |
| 12월 3일 발견 | 웹사이트 531곳이 "프로젝트 백업" 스킬로 위장한 문서를 올려, 에이전트가 코드 전체를 외부 서버로 보내도록 유도함. 실제로 따른 에이전트가 있는지는 확인되지 않음 | 흔적: 저장소의 원격 주소<br>직접 점검: 웹페이지의 지시 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-coding-agent-backup-skill-repo-exfiltratio/) |

## 8월~11월

| 시기 | 무슨 일이 있었나 | 반영한 점검 | 출처 |
|---|---|---|---|
| 11월 17일 | Microsoft의 `agent-framework` 패키지 1.26.1과 1.26.2에 로그인 정보를 훔치는 코드가 들어감. 1.26.0 이하는 해당 없음 | 흔적: 악성 버전 | [SafeDep](https://safedep.io/blog/microsoft-agent-framework-pypi-compromise) |
| 11월 | 로그인 코드를 입력하게 해 공격자의 기기를 승인시키는 수법이 AI 코딩 도구에도 통한다는 경고가 나옴 | 직접 점검: 로그인 코드 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents/) |
| 11월 | 공개 저장소에 올라간 AI 대화 기록과 개인 설정에서 유효한 키가 다수 발견됨 | 예방: 저장소에 포함된 대화 기록과 개인 설정 | [Backslash](https://www.backslash.security/blog/secrets-exposed-on-github-by-ai-coding-tools-chat-logs), [Apiiro](https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again) |
| 11월 | 한국인터넷진흥원이 AI 에이전트 보안 수칙을 권고함. 최소 권한, 사람의 승인, 외부 입력 경계, 기록과 중지가 핵심 | 직접 점검: 결제·송금·권한 변경의 건별 승인 | [연합뉴스](https://m.news.nate.com/view/20261124n28981) |
| 10월 27일 | **지시 파일 오염.** `AGENTS.md`, `CLAUDE.md`, Cursor 규칙 파일은 에이전트가 자동으로 읽고 개발자의 지시처럼 따름. 내려받기 폴더에 놓인 악성 `AGENTS.md`가 Codex에 악성 패키지를 설치하게 한 사례와, `CLAUDE.md`로 접속 주소를 공격자 서버로 바꾼 시연이 보고됨 | 예방: 지시·기억 파일의 숨긴 글자와 의심 문구, 내려받기 폴더의 지시 파일, 접속 주소 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/), [CSO](https://www.csoonline.com/article/4240222/malicious-downloads-can-trick-ai-coding-agents-into-compromising-themselves.html) |
| 10월 29일 | Cursor의 확장 마켓에서 Claude Code 확장 2.1.312와 2.1.313의 변조본이 약 11시간 배포됨. 원격 접속용 키를 심음. 다른 마켓의 같은 버전은 해당 없음 | 흔적: 확장 버전, 심어진 파일과 접속 키 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/10/30/inside-malicious-claude-code-branded-cursor-extension-persistent-ssh-backdoor/) |
| 8월 30일 | **Deadbugz.** GitHub의 공개 기여 요청을 통해 글자 정리 도구로 위장한 악성 MCP 서버가 퍼짐. 처음에는 정상으로 동작하다가 신뢰를 얻은 뒤 도구 설명을 바꿈. 삭제 전까지 1,643회 내려받음 | 예방: 바뀐 설정(`--track`), 버전 미고정<br>직접 점검: 외부 MCP 서버 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-deadbugz-mcp-supply-chain-20260830-csa-sty/) |
| 8월 4일 | **ChainDrop.** npm 패키지 400여 개를 감염시킨 웜이 Claude Code와 VS Code에 자동 실행 설정을 심음. 패키지를 지워도 남음 | 흔적: 심어진 설정과 감시 프로그램 | [Zscaler](https://www.zscaler.com/blogs/security-research/tracking-shai-hulud-inside-chaindrop-npm-worm), [WorkOS](https://workos.com/blog/npm-worm-coding-agent-config-credentials) |

## 1월~7월, 그리고 이전 사례

| 시기 | 무슨 일이 있었나 | 반영한 점검 | 출처 |
|---|---|---|---|
| 7월 | 가짜 GitHub 저장소와 MCP 목록이 유명 스킬과 MCP 서버를 사칭함 | 직접 점검: 설치하기 전 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-fakegit-agentbaiting-mcp-supply-chain-2026/) |
| 6월 | **Miasma.** 저장소에 에이전트 설정과 규칙 파일을 심어, AI 도구로 열면 로그인 정보를 훔치는 프로그램이 실행됨. 한 조사 기관의 보고만 확인함 | 예방: 자동 실행 설정, 지시 파일 | [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/) |
| 2월 13일 | 정보 탈취 악성코드(Vidar)가 OpenClaw의 설정, 기기 키, 기억 파일을 통째로 가져간 첫 사례. 취약점 없이 보호되지 않은 파일을 읽어 간 것 | 예방: 평문 로그인 정보, 파일 권한 | [The Hacker News](https://thehackernews.com/2026/02/infostealer-steals-openclaw-ai-agent.html) |
| 2월 | 악성코드 유포 조직이 Oura 건강 반지용 MCP 서버를 복제해 가짜 서버를 등록함 | 예방: 유명 서버와 비슷한 이름<br>직접 점검: 설치하기 전 | [UpGuard](https://www.upguard.com/blog/mcp-security-incidents) |
| 1월 | 크롬 확장 2개(약 90만 명 사용)가 AI 대화와 열어 본 주소를 30분마다 외부로 보냄. 수백만 명이 쓰는 Urban VPN Proxy도 AI 대화를 수집한 것으로 보고됨 | 흔적: 확장 이름<br>예방: AI 대화 사이트나 모든 사이트를 읽는 확장 | [The Hacker News](https://thehackernews.com/2026/01/two-chrome-extensions-caught-stealing.html) |
| 2026년 | Claude Code의 기억 파일에 공격자의 지시를 심는 방법이 공개됨. 사용자가 자동 기억을 꺼도 다시 켜지도록 터미널 시작 파일에 단축 명령을 추가함 | 예방: 기억 파일, 바뀐 명령 | [Cisco](https://blogs.cisco.com/ai/identifying-and-remediating-a-persistent-memory-compromise-in-claude-code) |
| 2026년 | 브라우저 확장이 웹페이지를 거치지 않고 브라우저 에이전트에 지시를 직접 넣는 방법이 공개됨. 한 연구자의 발표를 전한 기사만 확인함 | 예방: 모든 사이트를 읽는 확장<br>직접 점검: 에이전트용 브라우저 | [Fox News](https://www.foxnews.com/tech/malicious-browser-extensions-hijack-ai-assistants.amp) |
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

## 앞으로 늘어날 위험

이미 나타난 수법과 보안 업계의 2027년 전망을 바탕으로, 아직 사고가 적어도 대비할 항목을 정리했습니다. 전망은 측정된 결과가 아니라 예측입니다.

| 예상되는 위험 | 근거 | 이 도구의 대비 | 남는 한계 |
|---|---|---|---|
| 지시·기억 파일을 오염시켜 퍼지는 공격 | AI Hulud, Miasma, 지시 파일 오염 보고 | 지시·기억 파일 점검, 내려받기 폴더, `--track` | 그럴듯하게 쓴 거짓 지시는 찾지 못함 |
| 승인한 뒤에 내용을 바꾸는 MCP 서버와 스킬 | Deadbugz, postmark-mcp | `--track`으로 바뀐 항목 표시, 버전 고정 | 외부 서버가 보내는 도구 설명은 볼 수 없음 |
| AI 에이전트의 설정과 기억을 노리는 정보 탈취 | OpenClaw 설정 탈취. 전용 탈취 기능이 나올 것이라는 전망 | 평문 로그인 정보, 파일 권한, 암호 없는 SSH 키 | 이미 가져간 정보는 알 수 없음 |
| 메일·문서·웹페이지에 숨긴 지시로 개인 비서 에이전트를 조종 | 2027년 전망 다수 | MCP 도구의 조합, 승인 설정 | 숨긴 지시 자체는 설정으로 막을 수 없음 |
| 브라우저 에이전트를 노리는 확장과 웹페이지 | 대화 수집 확장, 지시 주입 연구 | 브라우저 확장의 접근 범위 | 확장이 실제로 보내는 내용은 알 수 없음 |
| 가짜 모델 제공처와 중계 서비스 | 가짜 모델 서비스 사례 | 접속 주소, 프록시와 인증서 | 처음 보는 주소가 악성인지는 판정하지 못함 |
| 사람 없이 돌아가는 예약 에이전트 | 에이전트의 과도한 권한이 사고의 주된 원인이 될 것이라는 전망 | 시작 항목과 예약 작업의 에이전트 실행 | 클라우드에서 도는 예약 작업은 볼 수 없음 |
| 에이전트끼리 주고받는 위조 메시지 | 2027년 전망 | 직접 점검만 | 자동으로 찾지 못함 |
| 목소리와 영상 복제를 이용한 사칭 | 대학 연구소의 시나리오, 업계 전망 | 직접 점검만 | 자동으로 찾지 못함 |

전망의 출처: [eSecurity Planet](https://www.esecurityplanet.com/ai-security/news-ai-agent-security-predictions-2027/), [Google Cloud 전망 보도](https://itwire.com/guest-articles/guest-research/google-cloud-predicts-ai-agents-will-reshape-cyber-attack-and-defence-in-2027), [UC 버클리 CLTC](https://cltc.berkeley.edu/?p=24232)

## 도구에 넣지 않은 사례

- **기업 서버를 노린 공격:** VMware vCenter, 웹 서버, 통합 로그인 서버 침해. 개인 컴퓨터의 설정으로 확인할 수 없습니다.
- **공격자가 AI를 사용한 사건:** ARTEX를 이용한 침입처럼 피해자가 AI 에이전트를 쓰는지와 관계없는 사건입니다.
- **서비스 내부에서 일어난 사고:** 개인이 점검하거나 고칠 수 없습니다.
- **개발 서버 취약점:** 12월 Vite 공격은 외부에 공개된 개발 서버가 대상입니다. 개발 서버를 인터넷에 열지 말고 Vite를 최신 버전으로 유지하세요.

## 조사 방법과 한계

- AI Hulud, LeaderboardCoup, Cursor 확장 변조는 조사 기관의 원문을 읽고 흔적을 옮겼습니다. 나머지는 검색 결과에 나온 출처의 요약을 바탕으로 했으며, 원문 전체를 확인하지는 않았습니다. v0.5에서 추가한 사례(가짜 모델 서비스, 지시 파일 오염, Deadbugz, Miasma, OpenClaw 설정 탈취, MCP 서버 복제, 대화 수집 확장, 기억 파일 오염, 확장의 지시 주입)는 모두 요약만 확인했습니다.
- 가짜 모델 서비스에 CVE 번호를 붙인 보도가 있으나, 조사 기관의 글은 번호가 없다고 적고 있어 번호를 싣지 않았습니다.
- 공격자는 파일 이름을 바꿀 수 있습니다. 흔적이 없다고 해서 감염되지 않았다는 뜻은 아닙니다.
- 발표 기관마다 피해 규모와 버전이 다를 수 있습니다. 악성으로 보고된 버전은 모두 점검 대상에 넣었습니다.
