from pymongo import MongoClient, ASCENDING, DESCENDING
from config import MONGO_URI, MONGO_DB
from datetime import datetime, timedelta

client = MongoClient(MONGO_URI)
db = client[MONGO_DB]

iocs_collection = db['iocs']
lookups_collection = db['lookups']

def init_db():
    iocs_collection.create_index([('value', ASCENDING)], unique=True)
    iocs_collection.create_index([('last_seen', DESCENDING)])
    iocs_collection.create_index([('type', ASCENDING)])
    lookups_collection.create_index([('target', ASCENDING), ('timestamp', DESCENDING)])

def insert_ioc(ioc_data):
    ioc_data['updated_at'] = datetime.utcnow()
    iocs_collection.update_one(
        {'value': ioc_data['value']},
        {'$set': ioc_data, '$setOnInsert': {'created_at': datetime.utcnow()}},
        upsert=True
    )

def get_recent_iocs(limit=50):
    return list(iocs_collection.find().sort('last_seen', DESCENDING).limit(limit))

def get_threat_trend(days=7):
    end = datetime.utcnow()
    start = end - timedelta(days=days)
    pipeline = [
        {'$match': {'last_seen': {'$gte': start, '$lte': end}}},
        {'$group': {
            '_id': {'$dateToString': {'format': '%Y-%m-%d', 'date': '$last_seen'}},
            'count': {'$sum': 1}
        }},
        {'$sort': {'_id': 1}}
    ]
    return list(iocs_collection.aggregate(pipeline))

def get_type_distribution():
    pipeline = [
        {'$group': {'_id': '$type', 'count': {'$sum': 1}}},
        {'$sort': {'count': -1}}
    ]
    return list(iocs_collection.aggregate(pipeline))

def get_threat_level_distribution():
    pipeline = [
        {'$group': {'_id': '$threat_level', 'count': {'$sum': 1}}}
    ]
    return list(iocs_collection.aggregate(pipeline))

def get_stats():
    total = iocs_collection.count_documents({})
    high = iocs_collection.count_documents({'threat_level': 'High'})
    medium = iocs_collection.count_documents({'threat_level': 'Medium'})
    low = iocs_collection.count_documents({'threat_level': 'Low'})
    sources = len(iocs_collection.distinct('source'))
    last = iocs_collection.find_one(sort=[('last_seen', -1)])
    last_seen = last['last_seen'].isoformat() if last else None
    return {
        'total': total,
        'high': high,
        'medium': medium,
        'low': low,
        'sources': sources,
        'last_seen': last_seen
    }

def get_ip_addresses(limit=50):
    return list(iocs_collection.find({'type': 'ip'}, {'value': 1}).limit(limit))

def add_tag(value, tag):
    result = iocs_collection.update_one(
        {'value': value},
        {'$addToSet': {'tags': tag}}
    )
    return result.matched_count > 0

def save_lookup(target, is_ip, results):
    lookups_collection.insert_one({
        'target': target,
        'type': 'ip' if is_ip else 'domain',
        'results': results,
        'timestamp': datetime.utcnow()
    })

def get_lookup_history(target, limit=5):
    return list(lookups_collection.find(
        {'target': target},
        {'_id': 0, 'timestamp': 1, 'results': 1}
    ).sort('timestamp', DESCENDING).limit(limit))