from datetime import datetime, timezone
from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Request
from pymongo.errors import DuplicateKeyError
from config import MFA_SETUP_SECONDS, MFA_CHALLENGE_SECONDS
from database import users_collection
from dependencies import get_current_user
from schemas import UserRegister, UserLogin, UserResponse, TokenPair, MFARequired, TokenRefresh, PasswordConfirm, MFAEnable, MFAVerify, MFASetupResponse, UsernameUpdate, PasswordUpdate, AccountDelete, MessageResponse
from security import hash_password, verify_password, DUMMY_HASH, unauthorized
from tokens import create_session, get_session, rotate_refresh_token, revoke_session
from mfa import generate_mfa_secret, encrypt_secret, decrypt_secret, matching_counter, generate_provisioning_uri, generate_qr_code, create_challenge, get_challenge, consume_challenge, verify_account_otp
from rate_limit import limit, client_ip
router = APIRouter()

def public_user(user: dict) -> dict:
    return {'username': user['name'], 'email': user['email'], 'mfa_enabled': user.get('mfa_enabled', False)}

def active_user(user_id: str, version: int) -> dict:
    if not ObjectId.is_valid(user_id): raise unauthorized()
    user = users_collection.find_one({'_id': ObjectId(user_id)})
    if not user or user.get('auth_version', 0) != version: raise unauthorized('Account changed or no longer exists')
    if not user.get('is_active', False): raise HTTPException(403, 'Account is inactive')
    return user
def reauthenticate(user: dict, password: str, otp: str | None=None):
    limit('account_change', str(user['_id']), 10, 300)
    if not verify_password(password, user['password_hash']): raise unauthorized('Incorrect current password')
    verify_account_otp(user, otp)
def account_filter(user: dict) -> dict:
    return {'_id': user['_id'], 'auth_version': user['auth_version'], 'is_active': True}
@router.post('/register', response_model=UserResponse, status_code=201)
def register(data: UserRegister, request: Request):
    limit('register_ip', client_ip(request), 15, 60); email = data.email.lower()
    if users_collection.find_one({'email': email}): raise HTTPException(409, 'Email already registered')
    now = datetime.now(timezone.utc); user = {'name': data.username, 'email': email, 'password_hash': hash_password(data.password), 'is_active': True, 'mfa_enabled': False, 'auth_version': 0, 'created_at': now, 'updated_at': now}
    try: users_collection.insert_one(user)
    except DuplicateKeyError: raise HTTPException(409, 'Email already registered')
    return public_user(user)
@router.post('/login', response_model=TokenPair | MFARequired)
def login(data: UserLogin, request: Request):
    email = data.email.lower(); limit('login_ip', client_ip(request), 30, 60); limit('login_email', email, 8, 60); user = users_collection.find_one({'email': email}); valid_password = verify_password(data.password, user['password_hash'] if user else DUMMY_HASH)
    if not user or not valid_password: raise unauthorized('Invalid email or password')
    if not user.get('is_active', False): raise HTTPException(403, 'Account is inactive')
    user_id = str(user['_id']); version = user['auth_version']
    if user.get('mfa_enabled', False):
        challenge = create_challenge('login', {'user_id': user_id, 'version': version}, MFA_CHALLENGE_SECONDS); return {'mfa_required': True, 'challenge_token': challenge, 'expires_in': MFA_CHALLENGE_SECONDS}
    return create_session(user_id, version)
@router.get('/me', response_model=UserResponse)
def get_profile(user: dict=Depends(get_current_user)):
    return public_user(user)
@router.post('/refresh', response_model=TokenPair)
def refresh(data: TokenRefresh, request: Request):
    limit('refresh_ip', client_ip(request), 60, 60); sid = data.refresh_token.split('.', 1)[0]; session = get_session(sid)
    if session is None: raise unauthorized('Invalid or expired refresh token')
    limit('refresh_session', sid, 15, 60); user = active_user(session['user_id'], session['version']); return rotate_refresh_token(data.refresh_token, str(user['_id']), user['auth_version'])
@router.post('/logout', response_model=MessageResponse)
def logout(data: TokenRefresh, request: Request):
    limit('logout_ip', client_ip(request), 60, 60); revoke_session(data.refresh_token); return {'message': 'Logged out. Remove both tokens from the client.'}
@router.post('/mfa/setup', response_model=MFASetupResponse)
def mfa_setup(data: PasswordConfirm, user: dict=Depends(get_current_user)):
    if user.get('mfa_enabled', False): raise HTTPException(409, 'MFA is already enabled')
    reauthenticate(user, data.current_password); secret = generate_mfa_secret(); uri = generate_provisioning_uri(secret, user['email']); setup_token = create_challenge('setup', {'user_id': str(user['_id']), 'version': user['auth_version'], 'secret_encrypted': encrypt_secret(secret)}, MFA_SETUP_SECONDS)
    return {'setup_token': setup_token, 'qr_code': generate_qr_code(uri), 'provisioning_uri': uri, 'manual_key': secret, 'expires_in': MFA_SETUP_SECONDS}
@router.post('/mfa/enable', response_model=MessageResponse)
def mfa_enable(data: MFAEnable, user: dict=Depends(get_current_user)):
    uid = str(user['_id']); limit('mfa_enable', uid, 10, 300); limit('mfa_setup_token', data.setup_token, 5, MFA_SETUP_SECONDS)
    if user.get('mfa_enabled', False): raise HTTPException(409, 'MFA is already enabled')
    pending = get_challenge('setup', data.setup_token)
    if not pending or pending['user_id'] != uid or pending['version'] != user['auth_version']: raise unauthorized('Invalid or expired MFA setup')
    counter = matching_counter(decrypt_secret(pending['secret_encrypted']), data.otp)
    if counter is None: raise HTTPException(401, 'Invalid or expired OTP')
    if consume_challenge('setup', data.setup_token) is None: raise unauthorized('MFA setup already used')
    result = users_collection.update_one({**account_filter(user), 'mfa_enabled': False}, {'$set': {'mfa_enabled': True, 'mfa_secret_encrypted': pending['secret_encrypted'], 'mfa_last_counter': counter, 'updated_at': datetime.now(timezone.utc)}, '$inc': {'auth_version': 1}})
    if result.modified_count != 1: raise HTTPException(409, 'Account changed; start setup again')
    return {'message': 'MFA enabled. Log in again using a fresh authenticator code.'}
@router.post('/mfa/verify', response_model=TokenPair)
def mfa_verify(data: MFAVerify, request: Request):
    limit('mfa_verify_ip', client_ip(request), 30, 60); limit('mfa_login_token', data.challenge_token, 5, MFA_CHALLENGE_SECONDS); challenge = get_challenge('login', data.challenge_token)
    if not challenge: raise unauthorized('Invalid or expired MFA challenge')
    user_id = challenge['user_id']; version = challenge['version']; limit('mfa_verify_user', user_id, 10, 300); user = active_user(user_id, version)
    if not user.get('mfa_enabled', False): raise unauthorized('MFA is not enabled')
    verify_account_otp(user, data.otp)
    if consume_challenge('login', data.challenge_token) is None: raise unauthorized('MFA challenge already used')
    return create_session(user_id, version)
@router.patch('/me/username', response_model=UserResponse)
def update_username(data: UsernameUpdate, user: dict=Depends(get_current_user)):
    reauthenticate(user, data.current_password, data.otp); result = users_collection.update_one(account_filter(user), {'$set': {'name': data.username, 'updated_at': datetime.now(timezone.utc)}})
    if result.matched_count != 1: raise HTTPException(409, 'Account changed. Try again.')
    return public_user({**user, 'name': data.username})
@router.patch('/me/password', response_model=MessageResponse)
def update_password(data: PasswordUpdate, user: dict=Depends(get_current_user)):
    reauthenticate(user, data.current_password, data.otp)
    if data.current_password == data.new_password: raise HTTPException(400, 'New password must differ from current password')
    result = users_collection.update_one(account_filter(user), {'$set': {'password_hash': hash_password(data.new_password), 'updated_at': datetime.now(timezone.utc)}, '$inc': {'auth_version': 1}})
    if result.matched_count != 1: raise HTTPException(409, 'Account changed. Try again.')
    return {'message': 'Password updated. All sessions revoked; log in again.'}
@router.delete('/me', response_model=MessageResponse)
def delete_account(data: AccountDelete, user: dict=Depends(get_current_user)):
    reauthenticate(user, data.current_password, data.otp); result = users_collection.delete_one(account_filter(user))
    if result.deleted_count != 1: raise HTTPException(409, 'Account changed. Try again.')
    return {'message': 'Account deleted successfully.'}