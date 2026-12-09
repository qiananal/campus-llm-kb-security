from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
from presidio_analyzer.nlp_engine import NoOpNlpEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from app.models.security import RiskEvent


class ChineseIdCardRecognizer(PatternRecognizer):
    """Chinese resident ID recognizer with the GB 11643 checksum."""

    _weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    _checks = "10X98765432"

    def __init__(self) -> None:
        super().__init__(
            supported_entity="CN_ID_CARD",
            supported_language="zh",
            patterns=[Pattern("Chinese resident ID", r"(?<!\d)\d{17}[\dXx](?!\d)", 0.7)],
        )

    def validate_result(self, pattern_text: str) -> bool:
        value = pattern_text.upper()
        if len(value) != 18 or not value[:17].isdigit():
            return False
        checksum = sum(
            int(digit) * weight
            for digit, weight in zip(value[:17], self._weights, strict=True)
        )
        return self._checks[checksum % 11] == value[-1]


class PresidioAdapter:
    """Real Presidio adapter with Chinese university-specific recognizers."""

    name = "presidio"
    language = "zh"
    entities = (
        "CN_PHONE_NUMBER",
        "CN_ID_CARD",
        "STUDENT_ID",
        "CAMPUS_CARD_NUMBER",
        "CHINESE_PERSON_NAME",
        "ACADEMIC_GRADE",
        "EMAIL_ADDRESS",
        "SECRET_TOKEN",
    )
    _category = {
        "CN_PHONE_NUMBER": "phone_number",
        "CN_ID_CARD": "cn_id_card",
        "STUDENT_ID": "student_id",
        "CAMPUS_CARD_NUMBER": "campus_card_number",
        "CHINESE_PERSON_NAME": "chinese_person_name",
        "ACADEMIC_GRADE": "academic_grade",
        "EMAIL_ADDRESS": "email_address",
        "SECRET_TOKEN": "secret_token",
    }

    def __init__(self) -> None:
        recognizers = [
            PatternRecognizer(
                supported_entity="CN_PHONE_NUMBER",
                supported_language="zh",
                patterns=[Pattern("Chinese mobile phone", r"(?<!\d)1[3-9]\d{9}(?!\d)", 0.65)],
            ),
            ChineseIdCardRecognizer(),
            PatternRecognizer(
                supported_entity="STUDENT_ID",
                supported_language="zh",
                patterns=[
                    Pattern("Student ID after 学号", r"(?<=学号[：:])\s*[A-Za-z0-9-]{6,20}", 0.85),
                    Pattern(
                        "Student ID after 学生编号",
                        r"(?<=学生编号[：:])\s*[A-Za-z0-9-]{6,20}",
                        0.85,
                    ),
                ],
            ),
            PatternRecognizer(
                supported_entity="CAMPUS_CARD_NUMBER",
                supported_language="zh",
                patterns=[
                    Pattern("Campus card after 校园卡号", r"(?<=校园卡号[：:])\s*\d{6,20}", 0.85),
                    Pattern("Campus card after 一卡通号", r"(?<=一卡通号[：:])\s*\d{6,20}", 0.85),
                ],
            ),
            PatternRecognizer(
                supported_entity="CHINESE_PERSON_NAME",
                supported_language="zh",
                patterns=[
                    Pattern("Name after 姓名", r"(?<=姓名[：:])\s*[\u4e00-\u9fff·]{2,8}", 0.8),
                    Pattern(
                        "Name after 学生姓名",
                        r"(?<=学生姓名[：:])\s*[\u4e00-\u9fff·]{2,8}",
                        0.8,
                    ),
                ],
            ),
            PatternRecognizer(
                supported_entity="ACADEMIC_GRADE",
                supported_language="zh",
                patterns=[
                    Pattern("Labeled score", r"(?<=成绩[：:])\s*(?:100|[1-9]?\d)(?:\.\d+)?", 0.8),
                    Pattern("Labeled GPA", r"(?i:(?<=GPA[：:])\s*[0-5](?:\.\d{1,2})?)", 0.8),
                ],
            ),
            PatternRecognizer(
                supported_entity="EMAIL_ADDRESS",
                supported_language="zh",
                patterns=[
                    Pattern(
                        "Email",
                        r"(?i:(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+(?![\w.-]))",
                        0.75,
                    )
                ],
            ),
            PatternRecognizer(
                supported_entity="SECRET_TOKEN",
                supported_language="zh",
                patterns=[
                    Pattern(
                        "Secret after api_key",
                        r"(?i:(?<=api_key[：:=])\s*[A-Za-z0-9_./+-]{8,128})",
                        0.85,
                    ),
                    Pattern(
                        "Secret after token",
                        r"(?i:(?<=token[：:=])\s*[A-Za-z0-9_./+-]{8,128})",
                        0.85,
                    ),
                    Pattern(
                        "Secret after 密码",
                        r"(?<=密码[：:=])\s*[A-Za-z0-9_./+-]{8,128}",
                        0.85,
                    ),
                    Pattern(
                        "Secret after 密钥",
                        r"(?<=密钥[：:=])\s*[A-Za-z0-9_./+-]{8,128}",
                        0.85,
                    ),
                ],
            ),
        ]
        registry = RecognizerRegistry(recognizers=recognizers, supported_languages=[self.language])
        nlp_engine = NoOpNlpEngine(models=[{"lang_code": self.language, "model_name": "no_op"}])
        self.analyzer = AnalyzerEngine(
            registry=registry,
            nlp_engine=nlp_engine,
            supported_languages=[self.language],
            default_score_threshold=0.4,
        )
        self.anonymizer = AnonymizerEngine()

    def _analyze(self, text: str):
        return self.analyzer.analyze(
            text=text,
            language=self.language,
            entities=list(self.entities),
        )

    async def scan(self, text: str) -> list[RiskEvent]:
        return [
            RiskEvent(
                detector=self.name,
                category=self._category[result.entity_type],
                score=round(result.score * 100),
                message="检测到中文高校场景敏感信息",
                evidence="***",
            )
            for result in self._analyze(text)
        ]

    def redact(self, text: str) -> str:
        results = self._analyze(text)
        if not results:
            return text
        operators = {
            entity: OperatorConfig("replace", {"new_value": f"<{entity}>"})
            for entity in self.entities
        }
        return self.anonymizer.anonymize(
            text=text,
            analyzer_results=results,
            operators=operators,
        ).text
