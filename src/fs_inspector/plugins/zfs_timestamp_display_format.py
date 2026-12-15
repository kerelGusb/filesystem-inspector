from datetime import datetime

def display_timestamp(timestamp):
	return datetime.utcfromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')