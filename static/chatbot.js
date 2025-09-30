// static/chatbot.js
document.addEventListener('DOMContentLoaded', function() {
  // Connect to the Socket.IO server
  const socket = io();

  // Get all necessary elements from the DOM
  const chatbotIcon = document.getElementById('chatbot-icon');
  const chatWindow = document.getElementById('chat-window');
  const closeChatButton = document.getElementById('close-chat');
  const chatInput = document.getElementById('chat-input');
  const sendButton = document.getElementById('send-button');
  const chatMessages = document.getElementById('chat-messages');

  // --- Event Listeners ---

  // Toggles the chat window when the icon is clicked
  chatbotIcon.addEventListener('click', () => {
    chatWindow.classList.add('open');
    // Add an initial welcome message when the chat opens
    appendMessage('bot', "Hello! I'm your phishing assistant. Please paste a URL you want to check or ask me a question.");
  });

  // Closes the chat window when the close button is clicked
  closeChatButton.addEventListener('click', () => {
    chatWindow.classList.remove('open');
  });

  // Sends the message when the "Send" button is clicked
  sendButton.addEventListener('click', sendMessage);

  // Sends the message when the "Enter" key is pressed in the input field
  chatInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
      sendMessage();
    }
  });

  // --- WebSocket Event Handlers ---

  // Listens for a 'response' event from the Flask backend
  socket.on('response', (data) => {
    if (data.error) {
        appendMessage('bot', data.error);
    } else if (data.text) {
        // Handle a text-based response for questions
        appendMessage('bot', data.text);
    } else {
        // Handle a URL analysis response
        const riskMessage = `Risk Level: ${data.risk}\n\n${data.explanation}\n\nRecommendation: ${data.recommendation}`;
        appendMessage('bot', riskMessage);
    }
  });

  // --- Helper Functions ---

  // Function to send a message to the backend
  function sendMessage() {
    const messageText = chatInput.value.trim();
    if (messageText !== '') {
      appendMessage('user', messageText); // Display user's message in the chat
      socket.emit('message', {
        data: messageText
      }); // Send message to the Flask server
      chatInput.value = ''; // Clear the input field
    }
  }

  // Function to append a new message to the chat window
  function appendMessage(sender, text) {
    const messageElement = document.createElement('div');
    messageElement.classList.add('chat-message', sender);
    // Use innerText to prevent XSS attacks if text is from an untrusted source
    messageElement.innerText = text;
    chatMessages.appendChild(messageElement);
    // Auto-scroll to the bottom to show the newest message
    chatMessages.scrollTop = chatMessages.scrollHeight;
  }
});