import os
import json
import uuid
import urllib.request
import urllib.error
import re
from datetime import datetime, timezone

import boto3
import logging

# -------------------- Config & logging --------------------
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.getLogger().setLevel(LOG_LEVEL)
log = logging.getLogger(__name__)

SLACK_WEBHOOK_URL = os.environ["SLACK_WEBHOOK_URL"]
BUCKET = os.environ["REPORTS_BUCKET"]
PREFIX = os.getenv("REPORTS_PREFIX", "aws_infraestruture/delete_services/").strip("/")

DENY_PREFIXES = [p.strip() for p in os.getenv(
    "DENY_ISSUER_PREFIXES",
    "AWSServiceRoleFor,AWSCodeDeploy,AWSCodePipeline,CodeBuild,codebuild,ecsTaskExecutionRole,EKS,AWSCloudFormation,cloudformation,events,lambda,autoscaling"
).split(",") if p.strip()]

ALLOW_PREFIXES = [p.strip() for p in os.getenv("ALLOW_ISSUER_PREFIXES", "").split(",") if p.strip()]

s3 = boto3.client("s3")

# -------------------- Helpers --------------------
def _first(*vals):
    for v in vals:
        if isinstance(v, str) and v:
            return v
        if v not in (None, "", [], {}):
            return v
    return None

def _get(d, path, default=None):
    """Safe getter: _get(obj, 'a.b.0.c')"""
    cur = d
    for p in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(p)]
            except Exception:
                return default
        elif isinstance(cur, dict):
            if p in cur:
                cur = cur[p]
            else:
                return default
        else:
            return default
    return cur

def _ensure_prefix_markers():
    """
    S3 no necesita carpetas; si quieres verlas en consola, crea objetos vacíos como marcadores.
    Puedes quitar esta función si no te interesan.
    """
    try:
        root_key = f"{PREFIX.split('/')[0]}/"
        sub_key  = f"{PREFIX}/"
        for key in {root_key, sub_key}:
            s3.put_object(Bucket=BUCKET, Key=key, Body=b"")
    except Exception as e:
        log.warning("No se pudo crear markers de prefijo: %s", e)

def _post_to_slack(blocks):
    data = json.dumps({"blocks": blocks}).encode("utf-8")
    req = urllib.request.Request(
        SLACK_WEBHOOK_URL,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        log.error("Slack HTTPError %s: %s", e.code, e.read().decode("utf-8", "ignore"))
        raise
    except Exception as e:
        log.error("Slack error: %s", e)
        raise

# -------------------- Filtro anti-automatización --------------------
def _is_automation(detail: dict) -> bool:
    """
    Suprime eventos originados por servicios/roles de sistema/CI.
    Devuelve True si se debe SUPRIMIR.
    """
    ui = detail.get("userIdentity", {}) or {}

    # 1) Llamado por servicio de AWS (ej. autoscaling.amazonaws.com)
    if ui.get("type") == "AWSService":
        return True

    # 2) Tiene invokedBy → típicamente servicios (CodePipeline, CloudWatch Events, etc.)
    if ui.get("invokedBy"):
        issuer_name = (((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName") or "")
        for pref in ALLOW_PREFIXES:
            if issuer_name.startswith(pref):
                return False
        return True

    # 3) Rol asumido cuyo issuer empieza con prefijos denegados (service-linked roles, CI/CD, etc.)
    issuer_name = (((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName") or "")
    for pref in ALLOW_PREFIXES:
        if issuer_name.startswith(pref):
            return False
    for pref in DENY_PREFIXES:
        if issuer_name.startswith(pref):
            return True

    # 4) IAMUser / FederatedUser / AssumedRole sin prefijos prohibidos → NO suprimir
    return False

# -------------------- Extracción de recurso --------------------
_KMS_KEY_ID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")  # UUID típico de KMS

def _resource_from_event(evt):
    """
    Devuelve (resource_arn, resource_id, resource_type) lo mejor que se pueda.
    Soporta rutas comunes por servicio y heurísticas.
    """
    detail = evt.get("detail", {}) or {}
    rp = detail.get("requestParameters", {}) or {}
    relem = detail.get("responseElements", {}) or {}
    account = evt.get("account")
    region = evt.get("region")
    event_source = detail.get("eventSource")  # ej. ec2.amazonaws.com
    eshort = (event_source or "").split(".")[0]  # 'ec2', 'iam', 'kms', 'elasticloadbalancing', ...

    # 1) Directo desde el evento
    res_arn = None
    for r in evt.get("resources") or []:
        res_arn = r.get("ARN") or r.get("Arn") or r.get("arn")
        if res_arn:
            break
    res_arn = _first(
        res_arn,
        _get(detail, "resourceArn"),
        _get(rp, "resourceArn"),
        _get(rp, "targetGroupArn"),
        _get(relem, "resourceArn"),
        _get(relem, "targetGroupArn"),
        _get(relem, "ARN"),
        _get(relem, "arn"),
    )

    res_id = None
    rtype = None

    if eshort == "ec2":
        res_id = _first(
            _get(rp, "instancesSet.items.0.instanceId"),
            _get(rp, "networkInterfaceId"),
            _get(rp, "groupId"),
            _get(rp, "resourceId"),
        )
        if res_id and res_id.startswith("i-"):
            rtype = "ec2:instance"
            res_arn = res_arn or f"arn:aws:ec2:{region}:{account}:instance/{res_id}"
        elif res_id and res_id.startswith("sg-"):
            rtype = "ec2:security-group"
            res_arn = res_arn or f"arn:aws:ec2:{region}:{account}:security-group/{res_id}"

    elif eshort == "elasticloadbalancing":
        # ELBv2 (ALB/NLB/GWLB): ahora cubre targetGroupArn, listenerArn y loadBalancerArn
        res_arn = res_arn or _first(
            _get(rp, "targetGroupArn"),
            _get(rp, "listenerArn"),
            _get(rp, "loadBalancerArn"),
            _get(relem, "targetGroupArn"),
            _get(relem, "listenerArn"),
            _get(relem, "loadBalancerArn"),
        )
        if res_arn:
            if ":targetgroup/" in res_arn:
                rtype = "elbv2:target-group"
            elif ":listener/" in res_arn:
                rtype = "elbv2:listener"
            elif ":loadbalancer/" in res_arn:
                rtype = "elbv2:load-balancer"
            res_id = res_arn.split(":")[-1]  # p. ej. loadbalancer/app/name/hash
        else:
            # ELB clásico (v1) usa nombre en lugar de ARN
            name = _first(_get(rp, "loadBalancerName"), _get(relem, "loadBalancerName"))
            if name:
                rtype = "elb:classic-load-balancer"
                res_id = name
                res_arn = f"arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/{name}"

    elif eshort == "kms":
        key_id = _first(_get(rp, "keyId"), _get(relem, "keyId"))
        alias_name = _first(_get(rp, "aliasName"), _get(relem, "aliasName"))
        if key_id:
            if key_id.startswith("arn:aws:kms:"):
                res_arn = key_id
            elif _KMS_KEY_ID_RE.match(key_id):
                res_arn = f"arn:aws:kms:{region}:{account}:key/{key_id}"
            res_id = key_id
            rtype = "kms:key"
        elif alias_name:
            res_arn = f"arn:aws:kms:{region}:{account}:alias/{alias_name.lstrip('alias/')}"
            res_id = alias_name
            rtype = "kms:alias"

    elif eshort == "ssm":
        name = _first(_get(rp, "name"), _get(rp, "Names.0"))
        if name:
            res_id = name
            rtype = "ssm:parameter"
            n = name.lstrip("/")
            res_arn = res_arn or f"arn:aws:ssm:{region}:{account}:parameter/{n}"

    elif eshort == "ecr":
        repo = _first(_get(rp, "repositoryName"), _get(relem, "repository.repositoryName"))
        if repo:
            res_id = repo
            rtype = "ecr:repository"
            res_arn = res_arn or f"arn:aws:ecr:{region}:{account}:repository/{repo}"

    elif eshort == "secretsmanager":
        res_arn = res_arn or _first(_get(relem, "ARN"), _get(rp, "secretId"))
        res_id = _first(_get(rp, "name"), _get(rp, "secretId"))
        rtype = "secretsmanager:secret"

    elif eshort == "rds":
        res_id = _first(
            _get(rp, "dBParameterGroupName"),
            _get(rp, "dBClusterParameterGroupName"),
            _get(rp, "dBInstanceIdentifier"),
            _get(rp, "dBClusterIdentifier")
        )
        if res_id:
            rtype = "rds"

    elif eshort == "s3":
        b = _first(_get(rp, "bucketName"), _get(relem, "bucketName"))
        if b:
            res_id = b
            rtype = "s3:bucket"
            res_arn = res_arn or f"arn:aws:s3:::{b}"

    # Fallbacks
    if not res_id:
        res_id = _first(
            _get(rp, "groupId"),
            _get(rp, "resourceId"),
            _get(rp, "id"),
            _get(rp, "name"),
        )
    if not res_arn and _first(_get(relem, "arn"), _get(relem, "ARN")):
        res_arn = _first(_get(relem, "arn"), _get(relem, "ARN"))

    return res_arn, res_id, (rtype or eshort or "unknown")

# -------------------- Build summary / Slack / S3 --------------------
def _summarize(evt: dict):
    detail = evt.get("detail", {}) or {}
    user = detail.get("userIdentity", {}) or {}
    account = evt.get("account")
    region = evt.get("region")
    service = detail.get("eventSource")
    action = detail.get("eventName")
    event_time = detail.get("eventTime") or evt.get("time")
    event_id = detail.get("eventID") or evt.get("id") or str(uuid.uuid4())

    res_arn, res_id, rtype = _resource_from_event(evt)
    user_arn = user.get("arn") or f"{user.get('type')}"

    return {
        "event_id": event_id,
        "account": account,
        "region": region,
        "service": service,
        "action": action,
        "time": event_time,
        "user": user_arn,
        "resource_arn": res_arn,
        "resource_id": res_id,
        "resource_type": rtype,
        "source_ip": detail.get("sourceIPAddress"),
        "user_agent": detail.get("userAgent"),
        "readOnly": detail.get("readOnly"),
    }

def _slack_blocks(summary: dict):
    title = f"🔔 {summary.get('action')} — {summary.get('service')}"
    fields = [
        f"*Account:* `{summary.get('account')}`",
        f"*Region:* `{summary.get('region')}`",
        f"*User:* `{summary.get('user')}`",
        f"*Time:* `{summary.get('time')}`",
    ]
    if summary.get("resource_arn"):
        fields.append(f"*Resource ARN:* `{summary['resource_arn']}`")
    elif summary.get("resource_id"):
        fields.append(f"*Resource:* `{summary['resource_id']}`")

    return [
        {"type": "header", "text": {"type": "plain_text", "text": title}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": t} for t in fields]},
    ]

def _put_s3(summary: dict, raw_event: dict):
    now = datetime.now(timezone.utc)
    date_path = now.strftime("%Y/%m/%d")
    service = (summary.get("service") or "unknown").split(".")[0]
    action = summary.get("action") or "unknown"
    event_id = summary.get("event_id") or str(uuid.uuid4())
    key = f"{PREFIX}/{date_path}/{service}/{action}_{event_id}.json".replace("//", "/")

    body = {"summary": summary, "event": raw_event}
    s3.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        ContentType="application/json",
        ServerSideEncryption="AES256",  # cumple con buckets que exigen SSE-S3
    )
    return key

# -------------------- Handler --------------------
def lambda_handler(event, context):
    detail = (event or {}).get("detail", {}) or {}

    # Filtro de automatización (ruido de despliegues/servicios)
    if _is_automation(detail):
        log.info("Evento SUPRIMIDO (automatización): %s", json.dumps(detail.get("userIdentity", {})))
        return {"status": "suppressed"}

    log.debug("Evento recibido: %s", json.dumps(event)[:2000])

    # (Opcional) crea marcadores de "carpetas" para ver el prefijo en la consola de S3
    _ensure_prefix_markers()

    summary = _summarize(event)

    # Slack
    try:
        _post_to_slack(_slack_blocks(summary))
    except Exception:
        pass  # ya logueado

    # S3
    try:
        key = _put_s3(summary, event)
        log.info("Guardado en s3://%s/%s", BUCKET, key)
    except Exception as e:
        log.error("Error escribiendo en S3: %s", e)

    return {"status": "ok", "summary": summary}

