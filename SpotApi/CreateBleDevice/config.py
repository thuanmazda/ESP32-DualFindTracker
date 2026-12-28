#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

from SpotApi.CreateBleDevice.util import hours_to_seconds

# Legacy static microcontroller Fast Pair model ID accepted by Google Spot API.
mcu_fast_pair_model_id = "003200"
# Optional dedicated Fast Pair model ID for rotating FHN v2 trackers.
rotating_mcu_fast_pair_model_id = "003201"
# Default model ID for rotating registrations: Google Spot API accepts "003200"
# and may reject unknown model IDs like "003201". Rotating trackers registered
# under "003200" are tracked locally in Auth/rotating_trackers.json.
default_rotating_model_id = "003200"
max_truncated_eid_seconds_server = hours_to_seconds(4*24)