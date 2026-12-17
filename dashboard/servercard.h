
#ifndef SERVERCARD_H
#define SERVERCARD_H

#include <QFrame>
#include <QList>
#include <QStringList>

class QLabel;
class QMouseEvent;
class QPushButton;
class QVBoxLayout;

class ServerCard : public QFrame
{
    Q_OBJECT

public:
    enum class Mode
    {
        Main,
        Managed
    };

    explicit ServerCard(Mode mode, QWidget *parent = nullptr);

    void setTitle(const QString& title);
    void setSubtitle(const QString& subtitle);
    void setStatus(const QString& status);
    void setLines(const QStringList& lines);

signals:
    void clicked();
    void detailsRequested();

protected:
    void mousePressEvent(QMouseEvent *event) override;

private:
    void applyStatusStyle(const QString& status);

private:
    Mode mode_;

    QLabel *title_ = nullptr;
    QLabel *status_ = nullptr;
    QLabel *subtitle_ = nullptr;

    QVBoxLayout *linesLayout_ = nullptr;

    QList<QLabel *> lines_;

    QPushButton *details_ = nullptr;
};

#endif // SERVERCARD_H
