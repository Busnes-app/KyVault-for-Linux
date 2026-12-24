#pragma once
#include <QAbstractListModel>
#include <QJsonArray>

// The current list. Never holds a secret, only core `summary` objects.
class ItemModel : public QAbstractListModel
{
    Q_OBJECT
    Q_PROPERTY(int count READ count NOTIFY countChanged)
public:
    enum Role { IdRole = Qt::UserRole, NameRole, SubtitleRole, TypeRole, FavoriteRole, SharedRole, HasPasswordRole, HasTotpRole };
    using QAbstractListModel::QAbstractListModel;
    int rowCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    int count() const { return int(m_rows.size()); }
    // Keeps the view's position when only contents changed.
    void setRows(const QJsonArray& rows);
Q_SIGNALS:
    void countChanged();

private:
    QJsonArray m_rows;
};
