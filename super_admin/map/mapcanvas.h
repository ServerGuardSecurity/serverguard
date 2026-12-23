#ifndef MAPCANVAS_H
#define MAPCANVAS_H

#include <QGraphicsView>
#include <QScrollBar>
#include <QWheelEvent>

// Wheel zooms, dragging moves the map.
class MapCanvas final : public QGraphicsView
{
public:
    explicit MapCanvas(QGraphicsScene *scene, QWidget *parent = nullptr)
        : QGraphicsView(scene, parent)
    {
    setDragMode(QGraphicsView::ScrollHandDrag);
    setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setStyleSheet(QStringLiteral(
        "QGraphicsView { background: #FAF9F5; border: 1px solid #E2E0D8; border-radius: 10px; }"));
    }

    void zoom(qreal factor)
    {
        const qreal scale = transform().m11() * factor;
        if (scale < 0.1 || scale > 3.0)
            return;
        touched_ = true;
        this->scale(factor, factor);
    }

    void fitAll()
    {
        touched_ = false;
        const QRectF content = sceneRect();
        if (content.isEmpty() || viewport()->width() < 50)
            return;
        fitInView(content, Qt::KeepAspectRatio);
        if (transform().m11() > 1.0)  // a few servers should not become huge
        {
            resetTransform();
            centerOn(content.center());
        }
    }

    // Until the user zooms or moves the map it always shows everything.
    bool touched() const { return touched_; }

protected:
    void wheelEvent(QWheelEvent *event) override
    {
        if (event->angleDelta().y() != 0)
            zoom(event->angleDelta().y() > 0 ? 1.15 : 1 / 1.15);
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent *event) override
    {
        const QPoint before(horizontalScrollBar()->value(), verticalScrollBar()->value());
        QGraphicsView::mouseMoveEvent(event);
        if (before != QPoint(horizontalScrollBar()->value(), verticalScrollBar()->value()))
            touched_ = true;
    }

    void resizeEvent(QResizeEvent *event) override
    {
        QGraphicsView::resizeEvent(event);
        if (!touched_)
            fitAll();
    }

private:
    bool touched_ = false;
};

#endif // MAPCANVAS_H
