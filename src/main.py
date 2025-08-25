import json
import os
import subprocess
import re
import datetime
import time
from datetime import timedelta
from elasticsearch import Elasticsearch

# --- 설정 ---
ELASTICSEARCH_HOST = 'localhost'
ELASTICSEARCH_PORT = 9200
ELASTICSEARCH_INDEX = 'kafka-events-*'
POLLING_INTERVAL = 10
SBOM_BASE_PATH = './sboms'
RESULTS_DIR = '../result'

# 스캔에서 제외할 네임스페이스 목록
# 이 목록에 있는 네임스페이스에서 발생하는 로그는 무시됩니다.
EXCLUDED_NAMESPACES = ['kube-system', 'kube-public', 'kubernetes-dashboard',]


# --- 메인 로직 ---

def parse_pod_context(pod_context_str):
    """
    pod_context 문자열에서 네임스페이스와 Pod 이름을 추출합니다.
    """
    match = re.search(r'\[Pod: (.*?)/(.*?)\]', pod_context_str)
    if match:
        namespace = match.group(1)
        pod_name_full = match.group(2)
        pod_name_base = '-'.join(pod_name_full.split('-')[:-2]) if len(pod_name_full.split('-')) > 2 else pod_name_full
        return namespace, pod_name_base
    return None, None

def find_sbom_path(namespace, pod_name):
    """
    네임스페이스와 Pod 이름을 기반으로 SBOM 파일 경로를 찾습니다.
    """
    sbom_path = os.path.join(SBOM_BASE_PATH, namespace, f"{pod_name}.json")
    if os.path.exists(sbom_path):
        return sbom_path
    return None

def run_grype_scan(sbom_path):
    """
    주어진 SBOM 파일 경로에 대해 Grype 스캔을 실행하고 결과를 JSON으로 반환합니다.
    """
    if not sbom_path:
        return None
    print(f"[{sbom_path}] 파일에 대한 취약점 스캔을 시작합니다...")
    command = ['grype', f'sbom:{sbom_path}', '-o', 'json']
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        vulnerabilities = json.loads(result.stdout)
        print(f"스캔 완료. {len(vulnerabilities.get('matches', []))}개의 취약점을 발견했습니다.")
        return vulnerabilities
    except Exception as e:
        print(f"Grype 스캔 중 오류 발생: {e}")
        return None

def main():
    """
    Elasticsearch를 주기적으로 폴링하여 메시지를 처리하는 메인 함수
    """
    print("실시간 시스템 콜 기반 취약점 분석기 시작 (최종 수정본)")
    print(f"Elasticsearch: http://{ELASTICSEARCH_HOST}:{ELASTICSEARCH_PORT}, 인덱스: {ELASTICSEARCH_INDEX}")
    print(f"제외 네임스페이스: {EXCLUDED_NAMESPACES}")
    
    os.makedirs(RESULTS_DIR, exist_ok=True)
    print(f"결과는 '{RESULTS_DIR}' 디렉토리에 저장됩니다.")

    try:
        es = Elasticsearch([{'host': ELASTICSEARCH_HOST, 'port': ELASTICSEARCH_PORT, 'scheme': 'http'}])
        if not es.ping():
            raise ConnectionError("Elasticsearch에 연결할 수 없습니다.")
        print("Elasticsearch 연결 성공.")
    except Exception as e:
        print(f"Elasticsearch 연결 실패: {e}")
        return

    scanned_sboms = set()
    initial_start_time = datetime.datetime.now(datetime.timezone.utc) - timedelta(minutes=10)
    last_timestamp = initial_start_time.isoformat(timespec='milliseconds')
    print(f"{last_timestamp} 이후의 로그부터 조회를 시작합니다.")

    try:
        while True:
            query = {
                "query": {"range": {"@timestamp": {"gt": last_timestamp}}},
                "sort": [{"@timestamp": {"order": "asc"}}],
                "size": 100
            }
            try:
                response = es.search(index=ELASTICSEARCH_INDEX, body=query)
                hits = response['hits']['hits']

                if not hits:
                    print(f"새로운 시스템 콜 로그가 없습니다. {POLLING_INTERVAL}초 후 다시 확인합니다.", end='\r')
                else:
                    print(f"\n{len(hits)}개의 새로운 시스템 콜 로그를 발견했습니다.")

                for hit in hits:
                    log_source = hit['_source']
                    message_str = log_source.get("message")

                    if not message_str:
                        continue

                    try:
                        syscall_data = json.loads(message_str)
                        pod_context = syscall_data.get("pod_context")
                    except (json.JSONDecodeError, TypeError):
                        continue
                    
                    if not pod_context or "Pod:" not in pod_context:
                        continue
                    
                    namespace, pod_name = parse_pod_context(pod_context)
                    if not namespace or not pod_name:
                        continue

                    # --- 제외 네임스페이스 확인 로직 ---
                    if namespace in EXCLUDED_NAMESPACES:
                        continue # 제외 목록에 있으면 다음 로그로 넘어감
                    # --- ---------------------------

                    print(f"\nPod 관련 시스템 콜 파싱 성공: {pod_context}")
                    
                    sbom_path = find_sbom_path(namespace, pod_name)
                    if not sbom_path:
                        print(f"SBOM 파일을 찾을 수 없습니다: Namespace='{namespace}', Pod='{pod_name}'")
                        continue

                    if sbom_path in scanned_sboms:
                        print(f"이미 스캔한 SBOM입니다. 건너뜁니다: {sbom_path}")
                        continue

                    scan_result = run_grype_scan(sbom_path)

                    if scan_result:
                        try:
                            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                            result_filename = f"{namespace}_{pod_name}_{timestamp}.json"
                            result_filepath = os.path.join(RESULTS_DIR, result_filename)
                            with open(result_filepath, 'w', encoding='utf-8') as f:
                                json.dump(scan_result, f, indent=2, ensure_ascii=False)
                            print(f"스캔 결과를 다음 파일에 저장했습니다: {result_filepath}")
                            scanned_sboms.add(sbom_path)
                        except Exception as e:
                            print(f"결과를 파일에 저장하는 중 오류가 발생했습니다: {e}")
                
                if hits:
                    last_timestamp = hits[-1]['_source']['@timestamp']

            except Exception as e:
                print(f"\nElasticsearch 조회 중 오류 발생: {e}")

            time.sleep(POLLING_INTERVAL)

    except KeyboardInterrupt:
        print("\n프로그램을 종료합니다.")
    except Exception as e:
        print(f"\n예기치 않은 오류가 발생했습니다: {e}")

if __name__ == "__main__":    
    main()
