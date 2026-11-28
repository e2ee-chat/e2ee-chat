const themeButton = document.getElementById('theme-button');
if (themeButton) {
  let theme = document.documentElement.getAttribute('data-theme');
  const themeIcon = themeButton.querySelector('.icon');
  if (theme === 'light') {
    themeIcon.classList.add('icon-sun');
  } else {
    themeIcon.classList.add('icon-moon');
  }
  themeButton.addEventListener('click', () => {
    if (theme === 'light') {
      theme = 'dark';
      themeIcon.classList.replace('icon-sun', 'icon-moon');
    } else {
      theme = 'light';
      themeIcon.classList.replace('icon-moon', 'icon-sun');
    }
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  });
}

function copyToClipboard(button) {
  const targetId = button.getAttribute('data-copy-target');
  const targetField = document.getElementById(targetId);
  const buttonIcon = button.querySelector('.icon');
  const buttonText = button.querySelectorAll('span')[1];
  const originalText = buttonText.textContent;
  navigator.clipboard.writeText(targetField.value.trim())
    .then(() => {
      buttonText.textContent = 'Copied';
      buttonIcon.classList.replace('icon-copy', 'icon-check');
      buttonIcon.classList.replace('icon-muted', 'icon-success');
      button.disabled = true;
      setTimeout(() => {
        buttonText.textContent = originalText;
        buttonIcon.classList.replace('icon-check', 'icon-copy');
        buttonIcon.classList.replace('icon-success', 'icon-muted');
        button.disabled = false;
      }, 2000);
    })
    .catch((error) => console.error(error));
}

document.querySelectorAll('button[data-copy-target]').forEach((button) => {
  button.addEventListener('click', () => {
    copyToClipboard(button);
  });
});

const togglePassword = document.getElementById('toggle-password');
if (togglePassword) {
  const password = document.getElementById('password');
  const icon = togglePassword.querySelector('.icon');
  togglePassword.addEventListener('click', () => {
    if (password.type === 'password') {
      password.type = 'text';
      icon.classList.replace('icon-eye-off', 'icon-eye');
    } else {
      password.type = 'password';
      icon.classList.replace('icon-eye', 'icon-eye-off');      
    }
  });
}

const createChatForm = document.getElementById('create-chat-form');
if (createChatForm) {
  createChatForm.addEventListener('submit', () => {
    createChatForm.querySelector('.btn-primary').disabled = true;
    createChatForm.querySelector('.btn-primary .loading').classList.remove('hidden');
  });
  const testKDF = document.getElementById('test-kdf');
  testKDF.addEventListener('click', async () => {
    testKDF.disabled = true;
    testKDF.querySelector('.loading').classList.remove('hidden');
    const data = new FormData(createChatForm);
    data.append('test_kdf', true);
    const start = performance.now();
    await fetch('', {method: 'POST', body: data});
    const end = performance.now();
    const durationSeconds = ((end - start) / 1000).toFixed(2);
    testKDF.querySelector('.loading').classList.add('hidden');
    testKDF.disabled = false;
    document.getElementById('kdf-time').textContent = `${durationSeconds} s`;
  });
}

const confirmChatForm = document.getElementById('confirm-chat-form');
if (confirmChatForm) {
  confirmChatForm.addEventListener('submit', () => {
    confirmChatForm.querySelector('.btn-primary').disabled = true;
    confirmChatForm.querySelector('.btn-primary .loading').classList.remove('hidden');
  });
}

const messageField = document.getElementById('message');
const messages = document.getElementById('messages');
if (messageField) {
  var operation;
  messageField.addEventListener('input', () => {
    messageField.style.height = 'auto';
    messageField.style.height = `${messageField.scrollHeight}px`;
    if (messageField.scrollHeight >= 220) {
      messages.style.paddingBottom = `${220}px`;
    } else {
      messages.style.paddingBottom = `${messageField.scrollHeight + 12}px`;
    }
    const message = messageField.value.trim();
    if (message) {
      const parts = message.split('|');
      if (parts.length === 2 && parts[0].length === 16 && !/\s/.test(message)) {
        operation = 'Decrypt';
      } else {
        operation = 'Encrypt';
      }
    } else {
      operation = '';
    }
    document.getElementById('new-message').setAttribute('data-tip', operation);
  });
}

function displayMessage(data) {
  const div = document.createElement('div');
  div.className = 'chat';
  const chatBubble = document.createElement('div');
  chatBubble.className = 'chat-bubble';
  const chatFooter = document.createElement('div');
  chatFooter.className = 'chat-footer text-base-content/50 hover:text-base-content/80 tooltip';
  if (data['is_my_message']) {
    div.classList.add('chat-end');
    chatBubble.classList.add('bg-primary/18');
    chatFooter.classList.add('tooltip-left');
  } else {
    div.classList.add('chat-start');
    chatBubble.classList.add('bg-base-200');
    chatFooter.classList.add('tooltip-right');
  }
  chatBubble.textContent = data['text'];
  div.appendChild(chatBubble);
  const date = new Date(data['created_at']);
  const formattedTime = date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
  });
  chatFooter.textContent = formattedTime;
  chatFooter.setAttribute('data-tip', date.toLocaleString());
  div.appendChild(chatFooter);
  messages.append(div);
}

const unlockChatForm = document.getElementById('unlock-chat-form');
if (unlockChatForm) {
  var vaultKey;
  unlockChatForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    unlockChatForm.querySelector('.btn-primary').disabled = true;
    unlockChatForm.querySelector('.loading').classList.remove('hidden');
    try {
      const data = new FormData(unlockChatForm);
      const res = await fetch(
        `${location.pathname}/unlock_chat`,
        {method: 'POST', body: data}
      );
      const context = await res.json();
      vaultKey = context['vault_key'];
      document.getElementById('chat-title-1').textContent = context['contact_name'];
      document.getElementById('chat-title-2').textContent = context['chat_id'];
      document.getElementById('contact_name').value = context['contact_name'];
      document.getElementById('v_hash').value = context['v_hash'];
      document.getElementById('unlock_chat_modal').close();
      document.getElementById('unlock-chat-button').classList.add('hidden');
      messageField.disabled = false;
      document.getElementById('verify-button').disabled = false;
      document.getElementById('contact-name-button').disabled = false;
      unlockChatForm.querySelector('.loading').classList.add('hidden');
      const res2 = await fetch(`${location.pathname}/decrypt_messages`, {
        method: 'POST',
        body: new URLSearchParams({vault_key: vaultKey})
      });
      const result = await res2.json();
      const msgList = result['messages'];
      if (msgList.length > 0) {
        for (const msg of msgList) {
          displayMessage(msg);
          window.scrollTo(0, document.body.scrollHeight);
        }
      } else {
        document.getElementById('verify_modal').setAttribute('open', '');
      }
    } catch (error) {
      console.error('Error:', error);
    }
  });
}

const newMessage = document.getElementById('new-message');
if (newMessage) {
  newMessage.addEventListener('click', async () => {
    const message = messageField.value.trim();
    if (!message) {
      return;
    }
    const data = new URLSearchParams({
      vault_key: vaultKey,
      message: message,
      operation: operation,
    });
    const res = await fetch(
      `${location.pathname}/new_message`,
      {method: 'POST', body: data}
    );
    const result = await res.json();
    const msgData = result['msg_data'];
    displayMessage(msgData);
    window.scrollTo(0, document.body.scrollHeight);
    if (result['encrypted']) {
      document.getElementById('encrypted').value = result['encrypted'];
      document.getElementById('encrypted_modal').setAttribute('open', '');
      document.getElementById('encrypted-button').classList.remove('hidden');
    } else {
      document.getElementById('encrypted-button').classList.add('hidden');
    }
    messageField.value = '';
    messageField.style.height = 'auto';
    messages.style.paddingBottom = `${messageField.scrollHeight + 12}px`;
    document.getElementById('new-message').removeAttribute('data-tip');
  });
}

const contactNameForm = document.getElementById('contact-name-form');
if (contactNameForm) {
  contactNameForm.addEventListener('submit', async (event) => {
    event.preventDefault();
      const data = new FormData(contactNameForm);
      data.append('vault_key', vaultKey);
      const res = await fetch(
        `${location.pathname}/change_contact_name`,
        {method: 'POST', body: data}
      );
      const context = await res.json();
      document.getElementById('chat-title-1').textContent = context['contact_name'];
  });
}
