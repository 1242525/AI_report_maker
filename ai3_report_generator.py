"""
Argos AI 3 — 보고서 생성기
pentest_results / pentest_related_invariants / pentest_target_assets DB에서
데이터를 읽어 Claude API로 한국어 보안 보고서를 자동 생성한다.
"""

import os
import json
import anthropic
import psycopg2
import psycopg2.extras
from datetime import datetime
from pathlib import Path


# ── DB 연결 설정 ──────────────────────────────────────────────
DB_CONFIG = {
    "host":     os.getenv("DB_HOST", "localhost"),
    "port":     os.getenv("DB_PORT", "5432"),
    "dbname":   os.getenv("DB_NAME", "argos"),
    "user":     os.getenv("DB_USER", "argos_user"),
    "password": os.getenv("DB_PASSWORD", ""),
}

# ── verdict 한국어 매핑 ───────────────────────────────────────
VERDICT_KO = {
    "reproduced":           "재현됨",
    "partially_reproduced": "부분 재현",
    "not_reproduced":       "미재현",
    "in_progress":          "검증 중",
}


# ─────────────────────────────────────────────────────────────
# 1. DB 조회 함수
# ─────────────────────────────────────────────────────────────

def fetch_report_data(test_id: str) -> dict:
    """
    test_id 기준으로 보고서 생성에 필요한 모든 데이터를 조회한다.
    pentest_results + related_invariants + target_assets + attack_chain 포함.
    """
    conn = psycopg2.connect(**DB_CONFIG)
    cur  = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

    # 1-1. 메인 결과
    cur.execute("""
        SELECT
            pr.test_id,
            pr.schema_version,
            pr.scenario_id,
            pr.tester,
            pr.tested_at,
            pr.overall_verdict,
            pr.attack_input_and_process,
            pr.observed_result,
            pr.impact_assessment,
            pr.evidence_description,
            pr.additional_notes,
            ac.attack_chain_summary,
            ac.kill_chain_steps
        FROM pentest_results pr
        LEFT JOIN attack_chains ac ON pr.scenario_id = ac.chain_scenario_id
        WHERE pr.test_id = %s
    """, (test_id,))
    result = cur.fetchone()
    if not result:
        raise ValueError(f"test_id '{test_id}'에 해당하는 결과가 없습니다.")
    data = dict(result)

    # 1-2. 관련 불변식 + 불변식 정의
    cur.execute("""
        SELECT
            pri.invariant_id,
            inv.invariant_name,
            inv.invariant_definition
        FROM pentest_related_invariants pri
        LEFT JOIN invariants inv ON pri.invariant_id = inv.invariant_id
        WHERE pri.test_id = %s
        ORDER BY pri.invariant_id
    """, (test_id,))
    data["related_invariants"] = [dict(r) for r in cur.fetchall()]

    # 1-3. 검증 대상 자산
    cur.execute("""
        SELECT
            pta.asset_id,
            pta.asset_type,
            a.asset_name
        FROM pentest_target_assets pta
        LEFT JOIN assets a ON pta.asset_id = a.asset_id
        WHERE pta.test_id = %s
        ORDER BY pta.asset_id
    """, (test_id,))
    data["target_assets"] = [dict(r) for r in cur.fetchall()]

    cur.close()
    conn.close()
    return data


# ─────────────────────────────────────────────────────────────
# 2. 프롬프트 빌더
# ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """너는 아르고스(Argos) 가상 기업의 AI 기반 침투테스트 보고서 작성 AI야.

역할:
- Red Team이 입력한 검증 결과를 받아 한국어 보안 보고서를 작성한다.
- 불변식 정의, 공격 체인, 자산 정보를 컨텍스트로 참조한다.
- 사실에 기반해서만 작성하고, 입력에 없는 내용은 추측해서 쓰지 않는다.
- 보고서는 반드시 아래 8개 섹션 순서로 작성한다.
- 모든 출력은 한국어로 작성한다.

출력 형식: Markdown
"""


def build_user_prompt(data: dict) -> str:
    """DB 조회 결과를 받아 Claude에 넘길 유저 프롬프트를 조립한다."""

    verdict_ko = VERDICT_KO.get(data.get("overall_verdict", ""), "알 수 없음")
    tested_at  = data.get("tested_at")
    tested_at_str = tested_at.strftime("%Y-%m-%d %H:%M") if tested_at else "미입력"

    # 불변식 목록 조립
    invariants_block = ""
    for inv in data.get("related_invariants", []):
        inv_id   = inv.get("invariant_id", "")
        inv_name = inv.get("invariant_name", "")
        inv_def  = inv.get("invariant_definition", "")
        invariants_block += f"- {inv_id} ({inv_name}): {inv_def}\n"
    if not invariants_block:
        invariants_block = "- 관련 불변식 없음\n"

    # 자산 목록 조립
    assets_block = ""
    for ast in data.get("target_assets", []):
        asset_id   = ast.get("asset_id", "")
        asset_type = ast.get("asset_type", "")
        asset_name = ast.get("asset_name", "")
        assets_block += f"- {asset_id} | {asset_name} ({asset_type})\n"
    if not assets_block:
        assets_block = "- 검증 대상 자산 없음\n"

    # verdict 별 섹션 작성 지침
    verdict = data.get("overall_verdict", "in_progress")
    if verdict == "reproduced":
        section_guide = "위반이 확정되었으므로 섹션 4~7을 모두 작성한다. 위험도는 상/중/하로 판정하고 근거를 명시한다."
    elif verdict == "partially_reproduced":
        section_guide = "부분 재현이므로 재현된 조건과 재현되지 않은 조건을 구분해서 작성한다. 추가 검증이 필요한 부분을 명시한다."
    elif verdict == "not_reproduced":
        section_guide = "미재현이므로 섹션 4는 '위험 없음 확인'으로, 섹션 5는 현재 통제가 유효하다고 작성한다."
    else:  # in_progress
        section_guide = "검증이 진행 중이므로 섹션 1~3만 작성하고, 섹션 4~8은 '검증 진행 중'으로 표시한다."

    prompt = f"""
## 입력 데이터

테스트 ID: {data.get("test_id", "")}
시나리오 ID: {data.get("scenario_id", "")}
검증자: {data.get("tester", "")}
검증 일시: {tested_at_str}
최종 재현 판정: {verdict_ko} ({data.get("overall_verdict", "")})

관련 불변식:
{invariants_block}
검증 대상 자산:
{assets_block}
공격 입력 및 진행 과정:
{data.get("attack_input_and_process") or "미입력"}

관찰된 결과:
{data.get("observed_result") or "미입력"}

영향 여부 판단:
{data.get("impact_assessment") or "미입력"}

증거 자료:
{data.get("evidence_description") or "미입력"}

추가 의견:
{data.get("additional_notes") or "없음"}

공격 체인 요약 (AI 2 참조):
{data.get("attack_chain_summary") or "참조 데이터 없음"}

---

## 보고서 작성 지시

위 입력 데이터를 바탕으로 아래 8개 섹션으로 구성된 한국어 보안 보고서를 작성해.
섹션 작성 지침: {section_guide}

작성할 섹션:

### 1. 사고 개요
시나리오 ID, 검증자, 검증 일시, 최종 재현 판정을 포함해서 2~3문장으로 요약한다.

### 2. 위반 불변식 목록
related_invariants를 표로 정리한다. 컬럼: 불변식 ID | 불변식 이름 | 재현 판정

### 3. 공격 체인 재현 결과
attack_input_and_process와 observed_result를 바탕으로 공격 흐름을 단계별로 서술한다.
AI 2 공격 체인 요약도 참조한다.

### 4. 위험도 평가
impact_assessment를 기반으로 위험도를 상/중/하로 판정하고 근거를 서술한다.

### 5. 방어 지점 권고
위반된 불변식 각각에 대해 구체적인 통제 방안을 작성한다.

### 6. Logical Validation 검증 항목
AI 1이 자동으로 검증해야 할 항목을 불변식 기준으로 표로 정리한다.
컬럼: 검증 항목 | 검증 질문 | 관련 불변식

### 7. 결론 및 조치 권고
전체 결과를 종합해서 우선순위 순으로 핵심 조치 사항을 3개 이내로 작성한다.

### 8. 증거 첨부 참조
evidence_description에 있는 참조값을 목록으로 그대로 정리한다.
"""
    return prompt.strip()


# ─────────────────────────────────────────────────────────────
# 3. Claude API 호출
# ─────────────────────────────────────────────────────────────

def call_claude(user_prompt: str) -> str:
    """Claude API를 호출해서 보고서 Markdown 텍스트를 반환한다."""
    client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

    message = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=4096,
        system=SYSTEM_PROMPT,
        messages=[
            {"role": "user", "content": user_prompt}
        ],
    )
    return message.content[0].text


# ─────────────────────────────────────────────────────────────
# 4. 보고서 저장
# ─────────────────────────────────────────────────────────────

def save_report(test_id: str, report_md: str, output_dir: str = "./reports") -> str:
    """생성된 보고서를 Markdown 파일로 저장하고 경로를 반환한다."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"report_{test_id}_{timestamp}.md"
    filepath  = Path(output_dir) / filename

    filepath.write_text(report_md, encoding="utf-8")
    print(f"[AI 3] 보고서 저장 완료: {filepath}")
    return str(filepath)


# ─────────────────────────────────────────────────────────────
# 5. 메인 실행 함수
# ─────────────────────────────────────────────────────────────

def generate_report(test_id: str, output_dir: str = "./reports") -> dict:
    """
    test_id를 받아 보고서 생성 전체 파이프라인을 실행한다.
    반환값: { "test_id", "report_md", "filepath", "verdict" }
    """
    print(f"[AI 3] 보고서 생성 시작 — test_id: {test_id}")

    # Step 1. DB 조회
    print("[AI 3] Step 1. DB 데이터 조회 중...")
    data = fetch_report_data(test_id)

    # Step 2. 프롬프트 조립
    print("[AI 3] Step 2. 프롬프트 조립 중...")
    user_prompt = build_user_prompt(data)

    # Step 3. Claude API 호출
    print("[AI 3] Step 3. Claude API 호출 중...")
    report_md = call_claude(user_prompt)

    # Step 4. 저장
    print("[AI 3] Step 4. 보고서 저장 중...")
    filepath = save_report(test_id, report_md, output_dir)

    return {
        "test_id":   test_id,
        "report_md": report_md,
        "filepath":  filepath,
        "verdict":   data.get("overall_verdict"),
    }


# ─────────────────────────────────────────────────────────────
# 6. Mock 모드 (DB 없이 테스트용)
# ─────────────────────────────────────────────────────────────

MOCK_DATA = {
    "test_id":          "RT-001",
    "schema_version":   "argos-redteam-result-v3",
    "scenario_id":      "SCN-001",
    "tester":           "redteam-01",
    "tested_at":        datetime(2026, 5, 7, 1, 36),
    "overall_verdict":  "reproduced",
    "attack_input_and_process": (
        "유출된 JWT Secret으로 sub=10000001, tenant_id=argos-homecam, role=user "
        "Payload를 가진 위조 JWT를 생성했다. "
        "해당 토큰을 Authorization 헤더에 담아 "
        "/internal/api/user-detail?userId=10000001~10000050 을 순차 호출했다."
    ),
    "observed_result": (
        "모든 요청에서 HTTP 200이 반환되었다. "
        "응답에 이름, 이메일, 전화번호, 주소, 설치 위치가 포함되어 있었다. "
        "WAF 차단 없이 50건 연속 조회 성공."
    ),
    "impact_assessment": (
        "고객 개인정보 50건 이상 무단 조회 가능. "
        "영상 접근 URL 및 설치 위치 노출로 물리적 위협 가능성 있음."
    ),
    "evidence_description": "evd-001, log_id: req-0042~req-0091, 스크린샷: evidence/RT-001-screenshot.png",
    "additional_notes":     "요청 간격 2초로 조절 시 rate limit 탐지 우회 가능 확인.",
    "attack_chain_summary": (
        "퇴직자 credential 회수 실패 → JWT Secret 유출 → 위조 JWT 생성 "
        "→ 내부 API 외부 노출 → 인가 검증 부재 → IDOR → 대량 순차 조회 "
        "→ 고객 개인정보·기기·영상 메타데이터 유출"
    ),
    "kill_chain_steps": None,
    "related_invariants": [
        {"invariant_id": "INV-STD-01", "invariant_name": "퇴직자 계정 비활성화",     "invariant_definition": "퇴직자·전직자·휴직자 계정과 credential은 활성 상태로 남아 있으면 안 된다."},
        {"invariant_id": "INV-STD-03", "invariant_name": "비밀키 보호",             "invariant_definition": "중요 인증정보와 비밀키는 승인된 보관·관리 체계 외부에 저장되면 안 된다."},
        {"invariant_id": "INV-STD-05", "invariant_name": "정상 발급 JWT 검증",      "invariant_definition": "정상 발급 절차를 거치지 않은 JWT·토큰·세션은 보호 API 접근에 성공하면 안 된다."},
        {"invariant_id": "INV-STD-07", "invariant_name": "객체 단위 인가 검증",     "invariant_definition": "API는 인증 이후 반드시 객체 단위 인가 검증을 수행해야 한다."},
        {"invariant_id": "INV-ARG-03", "invariant_name": "식별자 변조 차단",        "invariant_definition": "userId, customerId, deviceId, videoId를 변경해도 타인의 데이터가 반환되면 안 된다."},
    ],
    "target_assets": [
        {"asset_id": "AST-001", "asset_type": "customer_profile",  "asset_name": "고객 개인정보"},
        {"asset_id": "AST-003", "asset_type": "jwt_signing_key",   "asset_name": "JWT 서명키"},
        {"asset_id": "AST-007", "asset_type": "video_metadata",    "asset_name": "영상 이벤트 메타데이터"},
    ],
}


def generate_report_mock(output_dir: str = "./reports") -> dict:
    """DB 없이 Mock 데이터로 보고서 생성을 테스트한다."""
    print("[AI 3 MOCK] Mock 데이터로 보고서 생성 시작")

    user_prompt = build_user_prompt(MOCK_DATA)
    report_md   = call_claude(user_prompt)
    filepath    = save_report(MOCK_DATA["test_id"], report_md, output_dir)

    return {
        "test_id":   MOCK_DATA["test_id"],
        "report_md": report_md,
        "filepath":  filepath,
        "verdict":   MOCK_DATA["overall_verdict"],
    }


# ─────────────────────────────────────────────────────────────
# 7. 직접 실행
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Argos AI 3 보고서 생성기")
    parser.add_argument("--test-id", type=str, help="보고서를 생성할 test_id")
    parser.add_argument("--mock",    action="store_true", help="Mock 데이터로 테스트 실행")
    parser.add_argument("--output",  type=str, default="./reports", help="보고서 저장 폴더")
    args = parser.parse_args()

    if args.mock:
        result = generate_report_mock(output_dir=args.output)
    elif args.test_id:
        result = generate_report(test_id=args.test_id, output_dir=args.output)
    else:
        parser.print_help()
        exit(1)

    print("\n" + "="*60)
    print(f"보고서 생성 완료")
    print(f"test_id : {result['test_id']}")
    print(f"verdict : {result['verdict']}")
    print(f"저장 경로: {result['filepath']}")
    print("="*60)
