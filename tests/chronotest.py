import requests
import time
import json

def send_protected_post():
    """
    Sends a POST request to a local server with a dynamically generated
    'ChronoMark' timestamp header.
    """
    url = 'http://127.0.0.1:5000/protected-post'

    # --- Step 1: Generate the dynamic ChronoMark timestamp ---
    current_timestamp_ms = str(int(time.time() * 1000))
    print(f"Generated ChronoMark: {current_timestamp_ms}")

    # --- Step 2: Define all headers from your curl command ---
    headers = {
        'Accept': '*/*',
        'Accept-Language': 'en-US,en;q=0.6',
        'Connection': 'keep-alive',
        'Content-Type': 'application/json',
        'Origin': 'http://127.0.0.1:5000',
        'Referer': 'http://127.0.0.1:5000/',
        'Sec-Fetch-Dest': 'empty',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Site': 'same-origin',
        'Sec-GPC': '1',
        'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36',
        'sec-ch-ua': '"Chromium";v="136", "Brave";v="136", "Not.A/Brand";v="99"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Linux"',

        # --- Dynamic and sensitive headers ---
        # NOTE: This will fail!
        'ChronoMark': current_timestamp_ms,
        'OblivionSig': 'dolAgiag_PhoXM4z-etvAXvezPtzi9KzisH8BMYGaotarBOLQN2sIuphGoIBbYpym2Xn_GQSypqDcVp1xAnN2qLhXrD7v5c',
        'PhantomID': 'tvh9ctVkejUqc_U1j_elCuubRgbCu-UHTj7sgjypGWg',
        'Sigilus': '4PLvpTi1_zHAYwyT',
    }

    # --- Step 3: Define the data payload ---
    payload = {
        "clientMessage": "This is 100% automatic!"
    }

    # --- Step 4: Send the request and handle the response ---
    try:
        response = requests.post(url, headers=headers, json=payload)
        print(f"\nRequest sent to: {url}")
        print(f"Status Code: {response.status_code}")
        try:
            print("Response JSON:")
            print(json.dumps(response.json(), indent=2))
        except json.JSONDecodeError:
            print("Response Text:")
            print(response.text)

    except requests.exceptions.ConnectionError as e:
        print(f"\nConnection Error: Failed to connect to {url}.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    send_protected_post()
