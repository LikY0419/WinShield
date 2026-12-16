"""
自定义可视化控件：
- ScoreRingWidget: 丝滑动态渐变的安全健康分圆环仪表盘
- ClickableMetricCard: 可点击跳转对应工作区的统计指标卡片
- make_table_item / make_risk_item: 表格标准化单元格构造器
"""

from __future__ import annotations
from typing import Callable, Optional

from PySide6.QtCore import QEasingCurve, QRectF, Qt, QVariantAnimation
from PySide6.QtGui import QColor, QCursor, QFont, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QTableWidgetItem, QVBoxLayout, QWidget

from winshield.models import RiskLevel
from winshield.ui.theme import RISK_COLORS, is_dark_theme


class ScoreRingWidget(QWidget):
    """Mac Shield 风格克制深色安全健康分圆环"""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setFixedSize(156, 156)
        self._display_score: float = 100.0
        self._subtitle: str = "等待体检"

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(680)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_step)

    def set_score(self, target_score: int, subtitle: str = "综合评分") -> None:
        self._subtitle = subtitle
        self._anim.stop()
        self._anim.setStartValue(float(self._display_score))
        self._anim.setEndValue(float(max(0, min(100, target_score))))
        self._anim.start()

    def _on_anim_step(self, val: object) -> None:
        self._display_score = float(val)
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        rect = QRectF(14, 14, self.width() - 28, self.height() - 28)

        # 底色轨道圆环
        track_pen = QPen(QColor("#1E293B" if is_dark_theme() else "#E2E8F0"), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        # 根据分值选择主色调
        sc = self._display_score
        if sc >= 85:
            ring_color = QColor("#10B981")
        elif sc >= 65:
            ring_color = QColor("#F59E0B")
        else:
            ring_color = QColor("#EF4444")

        arc_pen = QPen(ring_color, 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(arc_pen)
        span_angle = int(-(sc / 100.0) * 360 * 16)
        painter.drawArc(rect, 90 * 16, span_angle)

        # 中心分数大字
        painter.setPen(QColor("#F8FAFC" if is_dark_theme() else "#0F172A"))
        num_font = QFont("Segoe UI", 30, QFont.Weight.Bold)
        painter.setFont(num_font)
        painter.drawText(QRectF(0, 34, self.width(), 56), Qt.AlignmentFlag.AlignCenter, f"{int(round(sc))}")

        # 副标题
        painter.setPen(QColor("#94A3B8" if is_dark_theme() else "#64748B"))
        sub_font = QFont("Microsoft YaHei UI", 9, QFont.Weight.DemiBold)
        painter.setFont(sub_font)
        painter.drawText(QRectF(0, 92, self.width(), 26), Qt.AlignmentFlag.AlignCenter, self._subtitle)
        painter.end()


class ClickableMetricCard(QFrame):
    """首页 4 大核心指标概览卡片，点击可直达对应工作区"""

    def __init__(
        self,
        title: str,
        value_text: str,
        hint_text: str,
        accent_hex: str = "#34D399",
        on_click: Optional[Callable[[], None]] = None,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setProperty("class", "MetricCard")
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self._on_click = on_click

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 13, 16, 13)
        layout.setSpacing(4)

        top_row = QHBoxLayout()
        self.lbl_title = QLabel(title)
        self.lbl_title.setProperty("class", "MutedText")
        self.lbl_title.setStyleSheet("font-size: 12px; font-weight: 600;")
        self.lbl_dot = QLabel("●")
        self.lbl_dot.setStyleSheet(f"color: {accent_hex}; font-size: 12px;")
        top_row.addWidget(self.lbl_title)
        top_row.addStretch()
        top_row.addWidget(self.lbl_dot)

        self.lbl_val = QLabel(value_text)
        self.lbl_val.setProperty("class", "HeadingText")
        self.lbl_val.setStyleSheet("font-size: 24px; font-weight: 700;")

        self.lbl_hint = QLabel(hint_text)
        self.lbl_hint.setProperty("class", "FaintText")
        self.lbl_hint.setStyleSheet("font-size: 11px;")

        layout.addLayout(top_row)
        layout.addWidget(self.lbl_val)
        layout.addWidget(self.lbl_hint)

    def update_metric(self, value_text: str, hint_text: str, accent_hex: Optional[str] = None) -> None:
        self.lbl_val.setText(value_text)
        self.lbl_hint.setText(hint_text)
        if accent_hex:
            self.lbl_dot.setStyleSheet(f"color: {accent_hex}; font-size: 12px;")

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton and self._on_click:
            self._on_click()
        super().mousePressEvent(event)


def make_table_item(text: str, align_center: bool = False, tooltip: str = "") -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    if align_center:
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
    if tooltip:
        item.setToolTip(tooltip)
    return item


def make_risk_item(risk: RiskLevel) -> QTableWidgetItem:
    fg_hex, bg_hex = RISK_COLORS.get(risk, ("#E2E8F0", "#1E293B"))
    prefix = {
        RiskLevel.CRITICAL: "● ",
        RiskLevel.HIGH: "● ",
        RiskLevel.MEDIUM: "● ",
        RiskLevel.LOW: "● ",
        RiskLevel.SAFE: "● ",
    }.get(risk, "")
    item = QTableWidgetItem(f"{prefix}{risk.value}")
    item.setFlags(Qt.ItemFlag.ItemIsSelectable | Qt.ItemFlag.ItemIsEnabled)
    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
    item.setForeground(QColor(fg_hex))
    bg_color = QColor(bg_hex)
    bg_color.setAlpha(120)  # 半透明底色，深/浅主题下都可读
    item.setBackground(bg_color)
    font = item.font()
    font.setBold(True)
    item.setFont(font)
    return item
