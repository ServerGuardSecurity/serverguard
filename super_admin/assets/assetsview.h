#ifndef ASSETSVIEW_H
#define ASSETSVIEW_H

#include <QHash>
#include <QString>
#include <QWidget>

class InfrastructureManager;
class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;

// The Assets page: data centers, networks, groups and servers as a tree,
// with the details and actions of the selected one next to it.
// InfrastructureManager fills the tree and runs the actions.
class AssetsView final : public QWidget
{
    Q_OBJECT

public:
    explicit AssetsView(InfrastructureManager *manager, QWidget *parent = nullptr);

    QTreeWidget *tree() const { return tree_; }

    // Call after the tree was filled.
    void treeChanged();

signals:
    void serverOpenRequested(QTreeWidgetItem *item);

private:
    QWidget *createHeader();
    QWidget *createSummary();
    QWidget *createDetails();
    void applyFilter();
    void updateDetails();

    InfrastructureManager *manager_ = nullptr;
    QTreeWidget *tree_ = nullptr;
    QLineEdit *search_ = nullptr;
    QLabel *emptyLabel_ = nullptr;
    QHash<QString, QLabel*> numbers_;

    QLabel *detailsTitle_ = nullptr;
    QLabel *detailsText_ = nullptr;
    QPushButton *openButton_ = nullptr;
    QPushButton *deleteButton_ = nullptr;
};

#endif // ASSETSVIEW_H
