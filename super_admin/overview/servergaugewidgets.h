#ifndef SERVERGAUGEWIDGETS_H
#define SERVERGAUGEWIDGETS_H

#include <QColor>
#include <QFont>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QRectF>
#include <QSizePolicy>
#include <QString>
#include <QTimer>
#include <QVector>
#include <QWidget>
#include <QtGlobal>

class NetworkGraphWidget final : public QWidget
{
public:
    explicit NetworkGraphWidget(QWidget *parent = nullptr)
        : QWidget(parent)
    {
        setMinimumHeight(220);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    }

    void addSample(double rxBytesPerSecond, double txBytesPerSecond)
    {
        rx_.append(qMax(0.0, rxBytesPerSecond));
        tx_.append(qMax(0.0, txBytesPerSecond));

        while (rx_.size() > maxSamples)
            rx_.removeFirst();
        while (tx_.size() > maxSamples)
            tx_.removeFirst();

        update();
    }

protected:
    void paintEvent(QPaintEvent *event) override
    {
        Q_UNUSED(event);

        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.fillRect(rect(), QColor("#111827"));

        const QRectF plot(
            48.0,
            28.0,
            qMax(40.0, width() - 68.0),
            qMax(40.0, height() - 60.0));

        double maximum = 1.0;
        for (double value : rx_)
            maximum = qMax(maximum, value);
        for (double value : tx_)
            maximum = qMax(maximum, value);
        maximum *= 1.15;

        QPen gridPen(QColor("#26364B"));
        gridPen.setWidth(1);
        painter.setPen(gridPen);

        QFont axisFont = painter.font();
        axisFont.setPixelSize(10);
        painter.setFont(axisFont);

        for (int row = 0; row <= 4; ++row)
        {
            const qreal y = plot.top() + plot.height() * row / 4.0;
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));

            painter.setPen(QColor("#718096"));
            const double scale = maximum * (4 - row) / 4.0;
            painter.drawText(
                QRectF(0, y - 9, 43, 18),
                Qt::AlignRight | Qt::AlignVCenter,
                formatRate(scale));
            painter.setPen(gridPen);
        }

        drawSeries(painter, plot, rx_, maximum, QColor("#35D0BA"));
        drawSeries(painter, plot, tx_, maximum, QColor("#5B8CFF"));

        painter.setPen(QColor("#A9B8CC"));
        painter.drawText(
            QRectF(plot.left(), height() - 25, plot.width(), 18),
            Qt::AlignLeft,
            QStringLiteral("60 seconds history • updates every 500 ms"));

        painter.setPen(QColor("#35D0BA"));
        painter.drawText(
            QRectF(plot.right() - 180, 5, 80, 18),
            Qt::AlignRight,
            QStringLiteral("● RX  %1").arg(formatRate(rx_.isEmpty() ? 0.0 : rx_.last())));
        painter.setPen(QColor("#5B8CFF"));
        painter.drawText(
            QRectF(plot.right() - 90, 5, 90, 18),
            Qt::AlignRight,
            QStringLiteral("● TX  %1").arg(formatRate(tx_.isEmpty() ? 0.0 : tx_.last())));
    }

private:
    static QString formatRate(double bytesPerSecond)
    {
        const double bits = bytesPerSecond * 8.0;
        if (bits >= 1000000000.0)
            return QString::number(bits / 1000000000.0, 'f', 1) + QStringLiteral(" Gbit/s");
        if (bits >= 1000000.0)
            return QString::number(bits / 1000000.0, 'f', 1) + QStringLiteral(" Mbit/s");
        if (bits >= 1000.0)
            return QString::number(bits / 1000.0, 'f', 1) + QStringLiteral(" Kbit/s");
        return QString::number(bits, 'f', 0) + QStringLiteral(" bit/s");
    }

    static void drawSeries(QPainter& painter, const QRectF& plot,
                           const QVector<double>& values, double maximum,
                           const QColor& color)
    {
        if (values.isEmpty())
            return;

        QPainterPath path;
        for (int index = 0; index < values.size(); ++index)
        {
            const qreal x = values.size() == 1
                                ? plot.left()
                                : plot.left() + plot.width() * index / (values.size() - 1.0);
            const qreal y = plot.bottom() - plot.height() * values.at(index) / maximum;

            if (index == 0)
                path.moveTo(x, y);
            else
                path.lineTo(x, y);
        }

        QPen pen(color);
        pen.setWidth(3);
        pen.setCapStyle(Qt::RoundCap);
        pen.setJoinStyle(Qt::RoundJoin);
        painter.setPen(pen);
        painter.drawPath(path);
    }

    static constexpr int maxSamples = 120;
    QVector<double> rx_;
    QVector<double> tx_;
};

class CircularGaugeWidget final : public QWidget
{
public:
    explicit CircularGaugeWidget(const QString& caption,
                                 const QColor& accent,
                                 QWidget *parent = nullptr)
        : QWidget(parent),
        caption_(caption),
        accent_(accent)
    {
        setMinimumSize(148, 148);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        animationTimer_.setInterval(25);
        connect(&animationTimer_, &QTimer::timeout, this, [this]()
                {
                    const double difference = targetValue_ - displayValue_;
                    if (qAbs(difference) < 0.5)
                    {
                        displayValue_ = targetValue_;
                        animationTimer_.stop();
                    }
                    else
                    {
                        displayValue_ += difference * 0.18;
                    }
                    update();
                });
    }

    void setValue(int value, const QString& detail)
    {
        targetValue_ = qBound(0, value, 100);
        detail_ = detail;
        animationTimer_.start();
        update();
    }

protected:
    void paintEvent(QPaintEvent *event) override
    {
        Q_UNUSED(event);

        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);

        const int side = qMin(width(), height());
        const QPointF center(width() / 2.0, height() / 2.0);
        const qreal radius = side * 0.34;
        const QRectF arcRect(center.x() - radius, center.y() - radius,
                             radius * 2.0, radius * 2.0);

        QPen trackPen(QColor("#27364B"));
        trackPen.setWidth(12);
        trackPen.setCapStyle(Qt::RoundCap);
        painter.setPen(trackPen);
        painter.drawArc(arcRect, 225 * 16, -270 * 16);

        QPen valuePen(accent_);
        valuePen.setWidth(12);
        valuePen.setCapStyle(Qt::RoundCap);
        painter.setPen(valuePen);
        painter.drawArc(arcRect, 225 * 16, -qRound(270.0 * displayValue_ / 100.0) * 16);

        painter.setPen(QColor("#F8FAFC"));
        QFont valueFont = painter.font();
        valueFont.setPixelSize(26);
        valueFont.setBold(true);
        painter.setFont(valueFont);
        painter.drawText(
            QRectF(center.x() - 55, center.y() - 22, 110, 38),
            Qt::AlignCenter,
            QString::number(qRound(displayValue_)) + QStringLiteral("%"));

        painter.setPen(QColor("#B7C4D6"));
        QFont captionFont = painter.font();
        captionFont.setPixelSize(12);
        captionFont.setBold(false);
        painter.setFont(captionFont);
        painter.drawText(QRectF(8, center.y() + 23, width() - 16, 20),
                         Qt::AlignCenter, caption_);

        painter.setPen(QColor("#718096"));
        QFont detailFont = painter.font();
        detailFont.setPixelSize(10);
        painter.setFont(detailFont);
        painter.drawText(QRectF(8, center.y() + 44, width() - 16, 18),
                         Qt::AlignCenter, detail_);
    }

private:
    QString caption_;
    QString detail_ = QStringLiteral("Waiting for data");
    QColor accent_;
    double displayValue_ = 0.0;
    double targetValue_ = 0.0;
    QTimer animationTimer_;
};

#endif // SERVERGAUGEWIDGETS_H