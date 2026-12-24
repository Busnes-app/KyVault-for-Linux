#include "ItemModel.h"

#include <QJsonObject>

int ItemModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : count();
}

QVariant ItemModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() >= count())
        return {};
    const QJsonObject o = m_rows.at(index.row()).toObject();
    switch (role) {
    case IdRole:
        return o.value(QLatin1String("id")).toString();
    case Qt::DisplayRole:
    case NameRole:
        return o.value(QLatin1String("name")).toString();
    case SubtitleRole:
        return o.value(QLatin1String("subtitle")).toString();
    case TypeRole:
        return o.value(QLatin1String("type")).toString();
    case FavoriteRole:
        return o.value(QLatin1String("favorite")).toBool();
    case SharedRole:
        return o.value(QLatin1String("organizationId")).isString();
    case HasPasswordRole:
        return o.value(QLatin1String("hasPassword")).toBool();
    case HasTotpRole:
        return o.value(QLatin1String("hasTotp")).toBool();
    default:
        return {};
    }
}

QHash<int, QByteArray> ItemModel::roleNames() const
{
    return {{IdRole, "itemId"},         {NameRole, "name"},         {SubtitleRole, "subtitle"},
            {TypeRole, "itemType"},     {FavoriteRole, "favorite"}, {SharedRole, "shared"},
            {HasPasswordRole, "hasPassword"}, {HasTotpRole, "hasTotp"}};
}

void ItemModel::setRows(const QJsonArray& rows)
{
    bool sameIds = rows.size() == m_rows.size();
    for (qsizetype i = 0; sameIds && i < rows.size(); ++i)
        sameIds = rows.at(i).toObject().value(QLatin1String("id")) == m_rows.at(i).toObject().value(QLatin1String("id"));
    if (sameIds) {
        if (m_rows != rows) {
            m_rows = rows;
            Q_EMIT dataChanged(index(0), index(count() - 1));
        }
        return;
    }
    beginResetModel();
    m_rows = rows;
    endResetModel();
    Q_EMIT countChanged();
}
