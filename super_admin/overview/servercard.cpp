
#include "servercard.h"

#include "common/serverdata.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QObject>
#include <QPushButton>
#include <QVBoxLayout>
#include <QFrame>
#include <QColor>

ServerCard::ServerCard(Mode mode, QWidget *parent)
    : QFrame(parent),
    mode_(mode)
{
    const bool isMain = mode_ == Mode::Main;

    setObjectName(isMain ? "mainServerCard" : "serverCard");

    setCursor(isMain
                  ? Qt::PointingHandCursor
                  : Qt::ArrowCursor);

    setAttribute(Qt::WA_StyledBackground, true);

    setMinimumWidth(220);

    // --------------------------------------------------
    // CARD STYLE
    // --------------------------------------------------

    setStyleSheet(QStringLiteral(

        "QFrame#serverCard {"
        "   background-color: #FFFFFF;"
        "   border: 1px solid #E5E1D8;"
        "   border-radius: 12px;"
        "}"

        "QFrame#serverCard:hover {"
        "   background-color: #FFFEFC;"
        "   border: 1px solid #D66C35;"
        "}"

        "QFrame#mainServerCard {"
        "   background-color: #FFFFFF;"
        "   border: 1px solid #D66C35;"
        "   border-radius: 14px;"
        "}"

        "QFrame#mainServerCard:hover {"
        "   background-color: #FFFCF8;"
        "   border: 1px solid #B95728;"
        "}"

        "QLabel {"
        "   background: transparent;"
        "   border: none;"
        "}"

        "QLabel#cardTitle {"
        "   color: #252525;"
        "   font-size: 17px;"
        "   font-weight: 700;"
        "}"

        "QLabel#cardSubtitle {"
        "   color: #77736D;"
        "   font-size: 12px;"
        "}"

        "QLabel#cardLine {"
        "   color: #514F4A;"
        "   font-size: 12px;"
        "}"

        "QLabel#cardStatus {"
        "   font-size: 11px;"
        "   font-weight: 700;"
        "   padding: 5px 10px;"
        "   border-radius: 6px;"
        "}"

        "QPushButton#detailsButton {"
        "   background-color: #D66C35;"
        "   color: #FFFFFF;"
        "   border: none;"
        "   border-radius: 7px;"
        "   padding: 8px 16px;"
        "   font-size: 12px;"
        "   font-weight: 700;"
        "}"

        "QPushButton#detailsButton:hover {"
        "   background-color: #B95728;"
        "}"

        "QPushButton#detailsButton:pressed {"
        "   background-color: #99451F;"
        "}"

        ));

    // --------------------------------------------------
    // MAIN LAYOUT
    // --------------------------------------------------

    auto *root = new QVBoxLayout(this);

    root->setContentsMargins(
        isMain ? 20 : 16,
        isMain ? 17 : 15,
        isMain ? 20 : 16,
        isMain ? 18 : 15
        );

    root->setSpacing(10);

    // --------------------------------------------------
    // MAIN SERVER ACCENT
    // --------------------------------------------------

    if (isMain)
    {
        auto *accent = new QFrame(this);

        accent->setFixedHeight(3);

        accent->setStyleSheet(
            "background-color: #D66C35;"
            "border: none;"
            "border-radius: 1px;"
            );

        root->addWidget(accent);
    }

    // --------------------------------------------------
    // HEADER
    // --------------------------------------------------

    auto *header = new QHBoxLayout();

    header->setSpacing(10);

    title_ = new QLabel(this);

    title_->setObjectName("cardTitle");

    title_->setWordWrap(true);

    header->addWidget(title_, 1);

    status_ = new QLabel(this);

    status_->setObjectName("cardStatus");

    status_->setAlignment(
        Qt::AlignCenter
        );

    status_->setSizePolicy(
        QSizePolicy::Maximum,
        QSizePolicy::Preferred
        );

    status_->hide();

    header->addWidget(
        status_,
        0,
        Qt::AlignRight | Qt::AlignVCenter
        );

    root->addLayout(header);

    // --------------------------------------------------
    // SUBTITLE
    // --------------------------------------------------

    subtitle_ = new QLabel(this);

    subtitle_->setObjectName("cardSubtitle");

    subtitle_->setWordWrap(true);

    subtitle_->hide();

    root->addWidget(subtitle_);

    // --------------------------------------------------
    // SEPARATOR
    // --------------------------------------------------

    auto *separator = new QFrame(this);

    separator->setFrameShape(QFrame::HLine);

    separator->setFixedHeight(1);

    separator->setStyleSheet(
        "background-color: #ECE9E2;"
        "border: none;"
        );

    root->addWidget(separator);

    // --------------------------------------------------
    // INFORMATION LINES
    // --------------------------------------------------

    linesLayout_ = new QVBoxLayout();

    linesLayout_->setSpacing(7);

    linesLayout_->setContentsMargins(0, 2, 0, 2);

    root->addLayout(linesLayout_);

    // --------------------------------------------------
    // DETAILS BUTTON
    // --------------------------------------------------

    if (!isMain)
    {
        details_ = new QPushButton(
            QObject::tr("Details"),
            this
            );

        details_->setObjectName("detailsButton");

        details_->setCursor(
            Qt::PointingHandCursor
            );

        details_->setMinimumHeight(34);

        details_->setMaximumWidth(150);

        connect(
            details_,
            &QPushButton::clicked,
            this,
            &ServerCard::detailsRequested
            );

        root->addWidget(
            details_,
            0,
            Qt::AlignLeft
            );
    }
}

// --------------------------------------------------
// TITLE
// --------------------------------------------------

void ServerCard::setTitle(const QString& title)
{
    title_->setText(title);
}

// --------------------------------------------------
// SUBTITLE
// --------------------------------------------------

void ServerCard::setSubtitle(const QString& subtitle)
{
    subtitle_->setText(subtitle);

    subtitle_->setVisible(
        !subtitle.isEmpty()
        );
}

// --------------------------------------------------
// STATUS STYLE
// --------------------------------------------------

void ServerCard::applyStatusStyle(const QString& status)
{
    const QColor color = serverStatusColor(status);

    const QString background = QString(
                                   "rgba(%1, %2, %3, 28)"
                                   )
                                   .arg(color.red())
                                   .arg(color.green())
                                   .arg(color.blue());

    status_->setStyleSheet(QString(
                               "QLabel#cardStatus {"
                               "   color: %1;"
                               "   background-color: %2;"
                               "   border: 1px solid rgba(%3, %4, %5, 65);"
                               "   border-radius: 6px;"
                               "   padding: 5px 10px;"
                               "   font-size: 11px;"
                               "   font-weight: 700;"
                               "}"
                               )
                               .arg(color.name())
                               .arg(background)
                               .arg(color.red())
                               .arg(color.green())
                               .arg(color.blue())
                           );
}

void ServerCard::setStatus(const QString& status)
{
    status_->setText(status);

    if (!status.isEmpty())
    {
        applyStatusStyle(status);
    }

    status_->setVisible(
        !status.isEmpty()
        );
}

// --------------------------------------------------
// INFORMATION LINES
// --------------------------------------------------

void ServerCard::setLines(const QStringList& lines)
{
    while (lines_.size() < lines.size())
    {
        auto *label = new QLabel(this);

        label->setObjectName("cardLine");

        label->setWordWrap(true);

        label->setTextInteractionFlags(
            Qt::TextSelectableByMouse
            );

        linesLayout_->addWidget(label);

        lines_.append(label);
    }

    for (int i = 0; i < lines_.size(); ++i)
    {
        const bool used = i < lines.size();

        lines_[i]->setVisible(used);

        if (used)
        {
            lines_[i]->setText(
                lines.at(i)
                );
        }
    }
}

// --------------------------------------------------
// MOUSE EVENTS
// --------------------------------------------------

void ServerCard::mousePressEvent(QMouseEvent *event)
{
    if (mode_ == Mode::Main &&
        event->button() == Qt::LeftButton)
    {
        emit clicked();

        event->accept();

        return;
    }

    QFrame::mousePressEvent(event);
}
