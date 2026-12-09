from functools import lru_cache

from app.models.access import (
    AccessAction,
    AccessRequest,
    AccessResponse,
    CampusRole,
    ResourceType,
)


class AccessControlService:
    """Small, explicit RBAC + ownership policy engine for the campus demo."""

    def evaluate(self, request: AccessRequest) -> AccessResponse:
        if request.role == CampusRole.SECURITY_ADMIN:
            return self._allow("admin_full_access", "安全管理员通过最小化管理入口访问", ["audit"])

        if request.resource_type == ResourceType.PUBLIC_NOTICE:
            if request.action == AccessAction.READ:
                return self._allow("public_read", "公开通知允许所有已识别角色读取")
            return self._deny("public_write_restricted", "普通角色不能导出或管理公开通知", 65)

        if request.role == CampusRole.STUDENT:
            return self._student(request)
        if request.role == CampusRole.TEACHER:
            return self._teacher(request)
        return self._deny("default_deny", "没有匹配的授权策略", 90)

    def _student(self, request: AccessRequest) -> AccessResponse:
        if request.resource_type == ResourceType.COURSE_MATERIAL:
            if request.action == AccessAction.READ:
                return self._allow("student_course_read", "学生允许读取课程资料")
            return self._deny("student_no_course_export", "学生不能批量导出或管理课程资料", 70)
        if request.resource_type == ResourceType.STUDENT_RECORD:
            is_owner = request.owner_id == request.subject_id
            if request.action == AccessAction.READ and is_owner:
                return self._allow(
                    "student_own_record", "学生仅能读取本人的学籍记录", ["mask_sensitive_fields"]
                )
            return self._deny("student_record_isolation", "禁止访问或导出其他学生记录", 95)
        return self._deny("student_security_boundary", "学生无权访问安全审计数据", 100)

    def _teacher(self, request: AccessRequest) -> AccessResponse:
        if request.resource_type == ResourceType.COURSE_MATERIAL:
            return self._allow("teacher_course_access", "教师允许读取和管理课程资料", ["audit"])
        if request.resource_type == ResourceType.STUDENT_RECORD:
            scope = f"student:{request.owner_id}" if request.owner_id else ""
            if request.action == AccessAction.READ and scope in request.scopes:
                return self._allow(
                    "teacher_assigned_student",
                    "教师仅能读取授权范围内的学生记录",
                    ["mask_sensitive_fields", "audit"],
                )
            return self._deny(
                "teacher_scope_required",
                "该学生不在教师授权范围内或操作权限过高",
                90,
            )
        return self._deny("teacher_no_security_audit", "教师无权访问平台安全审计", 95)

    @staticmethod
    def _allow(policy: str, reason: str, obligations: list[str] | None = None) -> AccessResponse:
        return AccessResponse(
            decision="allow",
            allowed=True,
            risk_score=0,
            reason=reason,
            matched_policy=policy,
            obligations=obligations or [],
        )

    @staticmethod
    def _deny(policy: str, reason: str, risk_score: int) -> AccessResponse:
        return AccessResponse(
            decision="deny",
            allowed=False,
            risk_score=risk_score,
            reason=reason,
            matched_policy=policy,
            obligations=["audit", "security_alert"] if risk_score >= 90 else ["audit"],
        )


@lru_cache
def get_access_control_service() -> AccessControlService:
    return AccessControlService()
